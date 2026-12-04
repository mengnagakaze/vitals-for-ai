import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import { z } from 'zod';
import { b64uDecode, decryptDay, encryptCommand, goalsContext, openDocument, sealDocument } from './crypto';
import { SECTIONS, isRealDate, type ConnectionProps, type Section, type WriteKind } from './env';
import type { DayRecord, Store } from './store';

const MAX_DAILY_RANGE = 31;
const MAX_SLIM_RANGE = 92;
const MAX_PENDING_WRITES = 100;

// Attached to every tool so the model reads the numbers the same way each time.
const READING_RULES = [
  'Reading rules:',
  "- Each record is one calendar day in the user's local time zone (the `tz` field).",
  '- Sleep belongs to the day the user woke up; bedtime may be on the previous evening.',
  '- A missing field or a missing day means "not recorded", never zero.',
  '- `not_shared` lists categories the user chose not to share with you; do not guess them.',
  '- This is wellness context, not a diagnosis. Do not give medical advice from it.',
].join('\n');

const dateString = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'Use YYYY-MM-DD');

type Day = { date: string; tz?: string } & Partial<Record<Section, unknown>>;

const json = (value: unknown) => ({
  content: [{ type: 'text' as const, text: JSON.stringify(value, null, 2) }],
});

const fail = (message: string) => ({
  isError: true,
  content: [{ type: 'text' as const, text: message }],
});

const STALE_KEY =
  "The user's health data was re-encrypted with a new key on their phone, so this connection can no longer read it. " +
  'Ask the user to disconnect and connect again from the Vitals for AI app.';

function addDays(date: string, days: number): string {
  const d = new Date(`${date}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

function checkRange(start: string, end: string, maxDays: number): string | null {
  if (!isRealDate(start) || !isRealDate(end)) {
    return 'Dates must be real calendar dates as YYYY-MM-DD.';
  }
  if (start > end) return 'start_date must not be after end_date.';
  if (addDays(start, maxDays - 1) < end) return `Range too long: ask for at most ${maxDays} days per call.`;
  return null;
}

/** Daily intake targets. A missing field means no target for that nutrient. */
interface Goals {
  v: 1;
  energy_kcal?: number;
  protein_g?: number;
  fat_g?: number;
  carbs_g?: number;
  updated_at: number;
  updated_by: string;
}

const GOAL_FIELDS = ['energy_kcal', 'protein_g', 'fat_g', 'carbs_g'] as const;

/** What a model sees: the targets and who last changed them, without internal fields. */
function describeGoals(goals: Goals | null) {
  if (!goals || GOAL_FIELDS.every((field) => goals[field] === undefined)) return null;
  return {
    energy_kcal: goals.energy_kcal ?? null,
    protein_g: goals.protein_g ?? null,
    fat_g: goals.fat_g ?? null,
    carbs_g: goals.carbs_g ?? null,
    updated_at: new Date(goals.updated_at * 1000).toISOString(),
    updated_by: goals.updated_by,
  };
}

class Reader {
  private readonly dataKey: Uint8Array;
  private readonly shared: Section[];

  constructor(
    private readonly store: Store,
    private readonly props: ConnectionProps,
  ) {
    const key = b64uDecode(props.dataKey);
    if (!key || key.length !== 32) throw new Error('Connection has no usable data key');
    this.dataKey = key;
    this.shared = SECTIONS.filter((section) => props.sections.includes(section));
  }

  get sharedSections(): Section[] {
    return this.shared;
  }

  get notShared(): Section[] {
    return SECTIONS.filter((section) => !this.shared.includes(section));
  }

  /**
   * Decrypts records in memory and keeps only what this connection may see. `stale` counts
   * records written with a newer key than the one this connection holds.
   */
  private async open(records: DayRecord[], only?: Section[]): Promise<{ days: Day[]; stale: number }> {
    const wanted = only ? this.shared.filter((section) => only.includes(section)) : this.shared;
    const days: Day[] = [];
    let stale = 0;
    for (const record of records) {
      if (record.keyId !== this.props.keyId) {
        stale++;
        continue;
      }
      let doc: Record<string, unknown>;
      try {
        doc = (await decryptDay(this.dataKey, this.props.userId, record.date, record.nonce, record.ciphertext)) as Record<
          string,
          unknown
        >;
      } catch {
        // Corrupt or tampered record: treated as not recorded rather than failing the whole call.
        continue;
      }
      const day: Day = { date: record.date };
      if (typeof doc.tz === 'string') day.tz = doc.tz;
      for (const section of wanted) {
        if (doc[section] !== undefined && doc[section] !== null) day[section] = doc[section];
      }
      days.push(day);
    }
    return { days, stale };
  }

  /**
   * The user's daily intake goals, or null if none are set. Goals sealed with a newer key than
   * this connection holds read as "none" here; the phone re-seals them when it next syncs.
   */
  async goals(): Promise<Goals | null> {
    const stored = await this.store.goals(this.props.userId);
    if (!stored || stored.keyId !== this.props.keyId) return null;
    try {
      return (await openDocument(this.dataKey, goalsContext(this.props.userId), stored.nonce, stored.ciphertext)) as Goals;
    } catch {
      return null;
    }
  }

  async setGoals(goals: Goals): Promise<void> {
    const sealed = await sealDocument(this.dataKey, goalsContext(this.props.userId), goals);
    await this.store.putGoals(this.props.userId, { keyId: this.props.keyId, ...sealed });
  }

  get clientName(): string {
    return this.props.clientName ?? 'AI app';
  }

  canWrite(kind: WriteKind): boolean {
    return this.props.write?.includes(kind) === true;
  }

  /**
   * Queues a write for the phone, sealed with this connection's key. Returns null when too many
   * are already waiting, which means the phone has not synced for a long time.
   */
  async queue(command: Record<string, unknown>): Promise<string | null> {
    if ((await this.store.countCommands(this.props.userId)) >= MAX_PENDING_WRITES) return null;
    const id = `c_${crypto.randomUUID().replace(/-/g, '')}`;
    const createdAt = Math.floor(Date.now() / 1000);
    const body = { ...command, v: 1, created_at: createdAt, client_name: this.props.clientName ?? 'AI app' };
    const sealed = await encryptCommand(this.dataKey, this.props.userId, id, body);
    await this.store.addCommand(this.props.userId, { id, keyId: this.props.keyId, createdAt, ...sealed });
    return id;
  }

  async range(start: string, end: string, only?: Section[]) {
    const records = await this.store.daysInRange(this.props.userId, start, end);
    return { ...(await this.open(records, only)), found: records.length };
  }

  async latest(limit: number) {
    const records = await this.store.latestDays(this.props.userId, limit);
    return { ...(await this.open(records)), found: records.length };
  }
}

/** Mean of every numeric field in a section, with how many days contributed. */
function averages(days: Day[], section: Section): Record<string, { mean: number; days: number }> | undefined {
  const sums = new Map<string, { total: number; count: number }>();
  for (const day of days) {
    const values = day[section];
    if (!values || typeof values !== 'object' || Array.isArray(values)) continue;
    for (const [field, value] of Object.entries(values)) {
      if (typeof value !== 'number' || !Number.isFinite(value)) continue;
      const entry = sums.get(field) ?? { total: 0, count: 0 };
      entry.total += value;
      entry.count++;
      sums.set(field, entry);
    }
  }
  if (sums.size === 0) return undefined;
  return Object.fromEntries(
    [...sums].map(([field, { total, count }]) => [field, { mean: Number((total / count).toFixed(1)), days: count }]),
  );
}

function buildServer(reader: Reader): McpServer {
  const server = new McpServer({ name: 'vitals-for-ai', version: '0.1.0' });
  const shared = reader.sharedSections;
  const scopeNote = { shared_sections: shared, not_shared: reader.notShared };
  const readOnly = { readOnlyHint: true, openWorldHint: false };

  server.registerTool(
    'health_overview',
    {
      title: 'Health overview',
      description: `The most recent day on record plus averages over the up-to-7 days before it. Start here.\n\n${READING_RULES}`,
      inputSchema: {},
      annotations: readOnly,
    },
    async () => {
      const { days, stale, found } = await reader.latest(8);
      if (found === 0) return json({ ...scopeNote, message: 'No health data has been synced yet.' });
      if (days.length === 0 && stale > 0) return fail(STALE_KEY);
      const latest = days[days.length - 1];
      const before = days.slice(0, -1);
      const previous: Record<string, unknown> = {};
      for (const section of shared) {
        if (section === 'workouts') continue;
        const mean = averages(before, section);
        if (mean) previous[section] = mean;
      }
      return json({
        ...scopeNote,
        latest_day: latest,
        ...(shared.includes('nutrition') ? { nutrition_goals: describeGoals(await reader.goals()) } : {}),
        previous_days: before.length ? { from: before[0].date, to: before[before.length - 1].date, averages: previous } : null,
      });
    },
  );

  server.registerTool(
    'health_daily',
    {
      title: 'Daily health summaries',
      description: `Full daily summaries for a date range (inclusive, at most ${MAX_DAILY_RANGE} days per call).\n\n${READING_RULES}`,
      inputSchema: {
        start_date: dateString.describe('First day, YYYY-MM-DD'),
        end_date: dateString.describe('Last day, YYYY-MM-DD'),
        sections: z
          .array(z.enum(SECTIONS))
          .optional()
          .describe('Limit the reply to these categories. Omit for everything shared.'),
      },
      annotations: readOnly,
    },
    async ({ start_date, end_date, sections }) => {
      const problem = checkRange(start_date, end_date, MAX_DAILY_RANGE);
      if (problem) return fail(problem);
      const { days, stale } = await reader.range(start_date, end_date, sections);
      if (days.length === 0 && stale > 0) return fail(STALE_KEY);
      return json({ ...scopeNote, from: start_date, to: end_date, days_with_data: days.length, days });
    },
  );

  if (shared.includes('sleep')) {
    server.registerTool(
      'health_sleep',
      {
        title: 'Sleep history',
        description: `Sleep only, one entry per night, for up to ${MAX_SLIM_RANGE} days per call. Use for sleep trends.\n\n${READING_RULES}`,
        inputSchema: {
          start_date: dateString.describe('First wake-up day, YYYY-MM-DD'),
          end_date: dateString.describe('Last wake-up day, YYYY-MM-DD'),
        },
        annotations: readOnly,
      },
      async ({ start_date, end_date }) => {
        const problem = checkRange(start_date, end_date, MAX_SLIM_RANGE);
        if (problem) return fail(problem);
        const { days, stale } = await reader.range(start_date, end_date, ['sleep']);
        if (days.length === 0 && stale > 0) return fail(STALE_KEY);
        const nights = days.filter((day) => day.sleep).map((day) => ({ date: day.date, ...(day.sleep as object) }));
        return json({
          from: start_date,
          to: end_date,
          nights_with_data: nights.length,
          averages: averages(days, 'sleep') ?? null,
          nights,
        });
      },
    );
  }

  if (shared.includes('workouts')) {
    server.registerTool(
      'health_workouts',
      {
        title: 'Workout history',
        description: `Individual workouts for up to ${MAX_SLIM_RANGE} days per call.\n\n${READING_RULES}`,
        inputSchema: {
          start_date: dateString.describe('First day, YYYY-MM-DD'),
          end_date: dateString.describe('Last day, YYYY-MM-DD'),
        },
        annotations: readOnly,
      },
      async ({ start_date, end_date }) => {
        const problem = checkRange(start_date, end_date, MAX_SLIM_RANGE);
        if (problem) return fail(problem);
        const { days, stale } = await reader.range(start_date, end_date, ['workouts']);
        if (days.length === 0 && stale > 0) return fail(STALE_KEY);
        const workouts = days.flatMap((day) =>
          Array.isArray(day.workouts) ? day.workouts.map((workout) => ({ date: day.date, ...(workout as object) })) : [],
        );
        return json({ from: start_date, to: end_date, count: workouts.length, workouts });
      },
    );
  }

  if (shared.includes('nutrition') || reader.canWrite('nutrition')) {
    server.registerTool(
      'get_nutrition_goals',
      {
        title: 'Nutrition goals',
        description:
          "The user's daily intake targets for energy, protein, fat and carbohydrate, and who last changed them. " +
          'null for a nutrient means no target is set. Compare against the `nutrition` section of a day to see progress.',
        inputSchema: {},
        annotations: readOnly,
      },
      async () => json({ goals: describeGoals(await reader.goals()) }),
    );
  }

  if (reader.canWrite('nutrition')) {
    const target = (max: number, what: string) =>
      z.number().min(0).max(max).nullable().optional().describe(`${what}. Omit to leave unchanged; null to remove the target.`);

    server.registerTool(
      'set_nutrition_goals',
      {
        title: 'Set nutrition goals',
        description: [
          "Sets the user's daily intake targets. Takes effect at once and shows in their Vitals for AI app with your name on it.",
          '',
          'Rules:',
          '- Only change goals when the user asks you to, or agrees to a change you proposed. Never on your own initiative.',
          '- Send only the nutrients you are changing; the others stay as they are.',
          '- Tell the user the new numbers. These are personal targets, not medical advice.',
        ].join('\n'),
        inputSchema: {
          energy_kcal: target(10000, 'Daily energy target in kilocalories'),
          protein_g: target(500, 'Daily protein target in grams'),
          fat_g: target(500, 'Daily fat target in grams'),
          carbs_g: target(1500, 'Daily carbohydrate target in grams'),
        },
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      },
      async (changes) => {
        if (GOAL_FIELDS.every((field) => changes[field] === undefined)) return fail('Nothing to change: give at least one target.');
        const current = await reader.goals();
        const next: Goals = { v: 1, updated_at: Math.floor(Date.now() / 1000), updated_by: reader.clientName };
        for (const field of GOAL_FIELDS) {
          const change = changes[field];
          const value = change === undefined ? current?.[field] : change;
          if (value !== null && value !== undefined) next[field] = Math.round(value);
        }
        await reader.setGoals(next);
        return json({ status: 'saved', goals: describeGoals(next) });
      },
    );
  }

  if (reader.canWrite('nutrition')) {
    server.registerTool(
      'log_nutrition',
      {
        title: 'Log nutrition',
        description: [
          "Records one meal or snack into the user's Apple Health: protein, fat, carbohydrate and energy.",
          '',
          'Rules:',
          '- Only log food the user told you they ate and asked you to record. Never log on your own initiative.',
          '- One call per meal or snack. Do not call again for the same food unless the user asks.',
          '- Grams are for what was actually eaten. If you estimated them, tell the user your numbers.',
          '- The entry reaches Apple Health when their iPhone next syncs, not instantly. Say so.',
          '- You cannot edit or delete an entry. The user removes mistakes in the Vitals for AI app.',
        ].join('\n'),
        inputSchema: {
          description: z.string().trim().min(1).max(120).describe('Short name of the food or meal, e.g. "beef noodle soup"'),
          protein_g: z.number().min(0).max(500).describe('Protein in grams'),
          fat_g: z.number().min(0).max(500).describe('Total fat in grams'),
          carbs_g: z.number().min(0).max(1000).describe('Total carbohydrate in grams'),
          energy_kcal: z
            .number()
            .min(0)
            .max(6000)
            .optional()
            .describe('Energy in kilocalories. Omit to have it derived from the three macros.'),
          eaten_at: z
            .string()
            .regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/, 'Use YYYY-MM-DDTHH:MM')
            .optional()
            .describe("When it was eaten, in the user's local time, as YYYY-MM-DDTHH:MM. Omit for right now."),
        },
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
      },
      async ({ description, protein_g, fat_g, carbs_g, energy_kcal, eaten_at }) => {
        if (protein_g + fat_g + carbs_g === 0 && !energy_kcal) return fail('Nothing to log: every value is zero.');
        if (eaten_at) {
          const [date, time] = eaten_at.split('T');
          const [hour, minute] = time.split(':').map(Number);
          if (!isRealDate(date) || hour > 23 || minute > 59) return fail('eaten_at is not a real date and time.');
          // The server does not know the user's time zone, so these bounds are a day generous.
          const today = new Date().toISOString().slice(0, 10);
          if (date > addDays(today, 1)) return fail('eaten_at is in the future.');
          if (date < addDays(today, -31)) return fail('eaten_at is more than a month ago.');
        }
        const entry = {
          description,
          protein_g: Number(protein_g.toFixed(1)),
          fat_g: Number(fat_g.toFixed(1)),
          carbs_g: Number(carbs_g.toFixed(1)),
          // 4 kcal per gram of protein and carbohydrate, 9 per gram of fat.
          energy_kcal: Math.round(energy_kcal ?? protein_g * 4 + carbs_g * 4 + fat_g * 9),
          energy_estimated: energy_kcal === undefined,
          eaten_at: eaten_at ?? null,
        };
        const id = await reader.queue({ kind: 'nutrition', ...entry });
        if (!id) {
          return fail(
            "Too many entries are waiting: the user's iPhone has not synced for a while. Ask them to open the Vitals for AI app, then try again.",
          );
        }
        return json({
          status: 'queued',
          id,
          logged: entry,
          note: "This appears in Apple Health when the user's iPhone next syncs: usually within a few hours, or right away if they open the Vitals for AI app. They can remove it there.",
        });
      },
    );
  }

  return server;
}

/** Stateless Streamable HTTP: a fresh server per request, JSON responses, no sessions. */
export async function handleMcp(request: Request, store: Store, props: ConnectionProps): Promise<Response> {
  const server = buildServer(new Reader(store, props));
  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
  });
  await server.connect(transport);
  return transport.handleRequest(request);
}
