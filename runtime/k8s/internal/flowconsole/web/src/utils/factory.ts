import type { FactoryBlockedModule, FactoryDORA, FactoryFlow, FactoryMilestone, FactoryModule, FactoryWindow } from '../types';
import { dur, pct, secs, stamp } from '../format';
import type { Translate } from '../i18n';

export const STATIONS = ['intake', 'admission', 'generation', 'verification', 'review', 'publication', 'external-review', 'repair', 'merge'];
export const MILESTONES = ['issue-received', 'admitted', 'generating', 'verified', 'reviewed', 'pr-published', 'merged', 'built', 'released', 'deployed', 'production-verified'];
export const STATES = ['reached', 'current', 'blocked', 'failed', 'stopped', 'pending', 'not-configured'];
const REPAIRS = ['verification', 'review', 'external-review'];
const REPOSITORY = /^[a-z0-9][a-z0-9._-]{0,99}\/[a-z0-9][a-z0-9._-]{0,99}$/;
// Same grammar as flowconsole.ProductionURLPattern: anything else is dropped.
const PRODUCTION = /^https?:\/\/[A-Za-z0-9.-]+(:([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?(\/([-A-Za-z0-9._~!$&()*+,;=:@/?]|%[0-9A-Fa-f]{2})*)?$/;

export { pct, dur };

export function categoryLabel(category: string, t: Translate): string {
  if (['delivered', 'in-progress', 'quarantined', 'unclassified', 'review-refused'].includes(category)) {
    return t(`fx.cat.${category}`);
  }
  const match = /^(.*)-(refused|stopped)$/.exec(category || '');
  if (match && STATIONS.includes(match[1])) return t(`fx.cat.${match[2]}`, { station: t(`fx.st.${match[1]}`) });
  return t('fx.cat.unclassified');
}

export function causeLabel(cause: string | undefined, t: Translate): string {
  if (cause === 'reason-not-recorded') return t('fx.cause.not-recorded');
  if (cause === 'module-plan-unknown') return t('pg.planunknown.cause');
  if (cause === 'unknown' || !cause) return t('fx.cause.unknown');
  return cause;
}

export function stationLabel(station: string, t: Translate): string {
  return STATIONS.includes(station) ? t(`fx.st.${station}`) : station;
}

/** Translated flow state; a state this build does not know shows as sent. */
export function stateLabel(state: string | undefined, t: Translate): string {
  const name = state || 'queued';
  const key = `fx.state.${name}`;
  const label = t(key);
  return label === key ? name : label;
}

export function blockedSummary(blocked: FactoryBlockedModule[] | undefined, t: Translate): string {
  const names = (blocked || []).map((b) => b.module);
  return names.length ? t('fx.blocked', { n: names.length, m: names.join(', ') }) : '';
}

export function awaitingSummary(awaiting: FactoryBlockedModule[] | undefined, t: Translate): string {
  const names = (awaiting || []).map((b) => b.module);
  return names.length ? t('fx.awaiting', { n: names.length, m: names.join(', ') }) : '';
}

export function frequency(perDay: number | null | undefined, t: Translate): string {
  if (perDay === undefined || perDay === null || !isFinite(perDay)) return '–';
  const one = (n: number) => String(Math.round(n * 10) / 10);
  if (perDay > 0 && perDay < 1) return t('fx.dora.perweek', { n: one(perDay * 7) });
  return t('fx.dora.perday', { n: one(perDay) });
}

function plural(t: Translate, key: string, n: number, vars?: Record<string, string | number>): string {
  return t(n === 1 ? `${key}.one` : key, vars);
}

export interface MetricTile {
  label: string;
  value: string;
  note: string;
  help: string;
}

export function hasDoraData(d: Partial<FactoryDORA>): boolean {
  return Boolean(d.deployments || d.productionChanges || d.pendingChanges || d.restored || d.openFailures || d.leadChanges || d.drills);
}

export function doraTiles(d: Partial<FactoryDORA>, t: Translate): MetricTile[] {
  const tiles: MetricTile[] = [];
  const days = Math.round((d.windowDays || 0) * 10) / 10;
  const daysText = plural(t, 'fx.dora.freq.days', days, { d: days });
  let note = d.deploymentFrequency === null || d.deploymentFrequency === undefined ? t('fx.dora.freq.none')
    : plural(t, 'fx.dora.freq.note', days, { n: d.deployments || 0, d: daysText });
  tiles.push({ label: t('fx.dora.freq'), value: frequency(d.deploymentFrequency, t), note, help: t('fx.dora.freq.help') });

  note = d.changeFailureRate === null || d.changeFailureRate === undefined ? t('fx.dora.cfr.none')
    : plural(t, 'fx.dora.cfr.note', d.productionChanges || 0, { n: d.changeFailures || 0, m: d.productionChanges || 0 });
  if (d.pendingChanges) note += t('fx.dora.pending', { n: d.pendingChanges });
  if (d.drills) note += plural(t, 'fx.dora.drills', d.drills, { n: d.drills });
  tiles.push({ label: t('fx.dora.cfr'), value: pct(d.changeFailureRate), note, help: t('fx.dora.cfr.help') });

  if (d.restored) note = plural(t, 'fx.dora.mttr.note', d.restored, { p90: dur(secs(d.mttrP90Seconds)), n: d.restored });
  else note = d.openFailures ? t('fx.dora.mttr.unrestored') : t('fx.dora.mttr.none');
  if (d.openFailures) note += plural(t, 'fx.dora.mttr.open', d.openFailures, { n: d.openFailures });
  tiles.push({ label: t('fx.dora.mttr'), value: d.restored ? dur(secs(d.mttrP50Seconds)) : '–', note, help: t('fx.dora.mttr.help') });

  note = d.leadChanges ? plural(t, 'fx.dora.lead.note', d.leadChanges, { p90: dur(secs(d.leadTimeForChangesP90Seconds)), n: d.leadChanges }) : t('fx.dora.lead.none');
  if (d.leadUnmeasured) note += t('fx.dora.lead.unmeasured', { n: d.leadUnmeasured });
  tiles.push({ label: t('fx.dora.lead'), value: d.leadChanges ? dur(secs(d.leadTimeForChangesP50Seconds)) : '–', note, help: t('fx.dora.lead.help') });
  return tiles;
}

export function milestoneLabel(name: string, t: Translate): string {
  return MILESTONES.includes(name) ? t(`pg.m.${name}`) : name;
}

export function stateOf(m?: FactoryMilestone): string {
  return m && STATES.includes(m.state) ? m.state : 'pending';
}

function findMilestone(flow: FactoryFlow, name?: string): FactoryMilestone | undefined {
  return (flow.milestones || []).find((m) => m.name === name);
}

export function progressSummary(flow: FactoryFlow, t: Translate): string {
  const p = flow?.progress;
  if (!p || !p.total) return '';
  const module = p.module ? ` (${p.module})` : '';
  if (p.stoppedAt) return t('pg.stopped', { m: milestoneLabel(p.stoppedAt, t), cause: causeLabel(p.cause, t) }) + module;
  const k = p.reached || 0;
  if (p.planUnknown && p.current) return t('pg.planunknown', { k, n: p.total });
  if (p.current) {
    const m = findMilestone(flow, p.current) || {} as FactoryMilestone;
    if (m.state === 'blocked') return t('pg.blocked', { k, n: p.total, m: milestoneLabel(p.current, t), why: m.diagnostic || t('pg.blocked.why') }) + module;
    const sub = m.sub === 'external-review' ? t('pg.sub.external-review') : '';
    return t('pg.current', { k, n: p.total, m: milestoneLabel(p.current, t) }) + (sub ? ` · ${sub}` : '');
  }
  if (p.superseded) return t('pg.superseded', { k, n: p.total });
  const reached = (flow.milestones || []).filter((m) => m.state === 'reached');
  const last = reached.length ? reached[reached.length - 1].name : '';
  return t('pg.done', { k, n: p.total, m: last ? milestoneLabel(last, t) : '' });
}

export function progressBadge(flow: FactoryFlow, t: Translate): string {
  const p = flow?.progress;
  if (!p || !(p.attempt && p.attempt > 1)) return '';
  if (p.repair && REPAIRS.includes(p.repair)) return t('pg.repair', { r: t(`pg.repair.${p.repair}`), n: p.attempt });
  return t('pg.attempt', { n: p.attempt });
}

export function describeMilestone(m: FactoryMilestone, t: Translate, stamp: (iso: string) => string): string {
  const state = stateOf(m);
  let text = `${milestoneLabel(m.name, t)} · ${t(`pg.state.${state}`)}`;
  if (state === 'reached') text += m.at ? ` ${stamp(m.at)}` : ` · ${t('pg.inferred')}`;
  if (m.diagnostic && ['failed', 'stopped', 'blocked'].includes(state)) text += `: ${causeLabel(m.diagnostic, t)}`;
  if (m.module) text += ` (${m.module})`;
  if (m.attempt && m.attempt > 1) text += ` · ${t('fx.attempt', { n: m.attempt })}`;
  if (typeof m.trace === 'string' && m.trace) text += ` · ${m.trace}`;
  return text;
}

export function moduleLine(m: FactoryModule, t: Translate): string {
  const state = STATES.includes(m.state) ? m.state : 'pending';
  let text = t('flow.module', { module: m.module || '–', state: t(`pg.state.${state}`), m: milestoneLabel(m.milestone, t) });
  if (m.diagnostic && ['failed', 'stopped', 'blocked'].includes(state)) text += `: ${causeLabel(m.diagnostic, t)}`;
  else if (m.diagnostic === 'superseded') text += ` · ${t('pg.superseded.module')}`;
  return text;
}

export function laneName(lane: string, issue?: number): string {
  return issue ? `#${issue}` : lane;
}

export function laneRoute(lane: string): string | null {
  const match = /^([^#]+)#([1-9][0-9]{0,9})$/.exec(lane || '');
  return match && REPOSITORY.test(match[1]) ? `#/flow/${match[1]}/${match[2]}` : null;
}

// Milliseconds from the previous reached milestone with a time to each
// milestone with a time; null where either end is unknown (ui/progress.js
// gaps — the stepper's "+{d}" column).
export function milestoneGaps(milestones: FactoryMilestone[] | undefined): (number | null)[] {
  let prev: number | null = null;
  return (milestones || []).map((m) => {
    if (!m.at || !['reached', 'failed', 'stopped'].includes(m.state)) return null;
    const at = Date.parse(m.at);
    const gap = prev === null || !isFinite(at) ? null : Math.max(0, at - prev);
    if (m.state === 'reached' && isFinite(at)) prev = at;
    return gap;
  });
}

// The flow has a published pull request once the pr-published milestone was
// reached or the publication station ran (ui/app.js renderFlow).
export function flowPublished(flow: FactoryFlow): boolean {
  return (flow.milestones || []).some((m) => m.name === 'pr-published' && m.state === 'reached')
    || (flow.path || []).includes('publication');
}

// Forge links, built only from the validated repository and the issue number
// (ui/progress.js issueURL/pullsURL). The flow events carry no pull request
// number: the PR link is a search for the issue's ai-sdlc/issue-<n>- branches.
export function issueURL(repository: string, issue: number): string | null {
  return REPOSITORY.test(repository || '') && Number.isInteger(issue) && issue > 0
    ? `https://github.com/${repository}/issues/${issue}`
    : null;
}

export function pullsURL(repository: string, issue: number): string | null {
  return issueURL(repository, issue)
    ? `https://github.com/${repository}/pulls?q=${encodeURIComponent(`is:pr head:ai-sdlc/issue-${issue}-`)}`
    : null;
}

export function productionURL(raw: string | undefined): string | null {
  return typeof raw === 'string' && raw.length <= 512 && PRODUCTION.test(raw) ? raw : null;
}

// The outcome chip of a flow row and of the drill-down: delivered or failed,
// else blocked stands apart from the rest of the in-flight work.
export function flowOutcome(flow: FactoryFlow, t: Translate): { color: 'green' | 'red' | 'orange' | 'blue'; text: string } {
  if (flow.outcome === 'delivered') return { color: 'green', text: t('fx.out.delivered') };
  if (flow.outcome === 'failed') return { color: 'red', text: t('fx.out.failed') };
  return { color: flow.state === 'blocked' ? 'orange' : 'blue', text: t('fx.out.inprogress') };
}

// windowText is the full, human description of the event window — the masthead
// chip shows only the compact range and keeps this as its tooltip.
export function windowText(w: FactoryWindow, t: Translate): string {
  let text = w.from ? t('fx.window', { from: stamp(w.from), to: stamp(w.to || w.now), n: w.events }) : t('fx.window.empty');
  if (w.span) text += t('fx.window.span', { span: w.span });
  text += t('fx.window.read', { t: stamp(w.now) });
  if (w.truncated) text += t('fx.window.truncated');
  return text;
}
