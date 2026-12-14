import {
  Button,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Panel,
  PanelHeader,
  PanelMain,
  PanelMainBody
} from '@patternfly/react-core';
import type { JSX, ReactNode } from 'react';
import { dur, pad } from '../../format';
import type { Translate } from '../../i18n';
import type { FlowEvent } from '../../types';
import {
  INSTANT_STAGES,
  stageColors,
  STAGE_INITIAL,
  workOf,
  type Lane,
  type LaneSpan,
  type TimedFlowEvent
} from '../../utils/timeline';

const WORK_GLYPH: Record<string, string> = { generative: '✦', automated: '⚙' };
// Issue links are built only from the validated repository pattern and the
// integer issue number, never from other event data (legacy issueLink).
const REPOSITORY = /^[a-z0-9][a-z0-9._-]{0,99}\/[a-z0-9][a-z0-9._-]{0,99}$/;

const stageName = (t: Translate, stage: string) => t(`stage.${stage}`);
const stageVerb = (t: Translate, stage: string) => {
  const verb = t(`verb.${stage}`);
  return verb === `verb.${stage}` ? stageName(t, stage) : verb;
};
const kindLabel = (t: Translate, kind: string) => t(`kind.${kind}`);

function clockMs(ms: number, seconds: boolean): string {
  const d = new Date(ms);
  const base = `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  return seconds ? `${base}:${pad(d.getSeconds())}` : base;
}

const utc = (ms: number) => new Date(ms).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');

/** Port of the legacy fmtAttribute: keys ending in Ms are durations, keys
 * ending in Bytes are sizes, anything else prints verbatim. */
export function formatAttribute(key: string, value: string): string {
  if (/Ms$/.test(key) && /^\d+$/.test(value)) return `${key.slice(0, -2)} ${dur(Number(value))}`;
  if (/Bytes$/.test(key) && /^\d+$/.test(value)) {
    const n = Number(value);
    return `${key.slice(0, -5)} ${n >= 1024 ? `${(n / 1024).toFixed(1)} KiB` : `${value} B`}`;
  }
  return `${key} ${value}`;
}

// The class glyph of a list row, with its name for assistive technology
// (legacy workGlyph): the class is never told by colour alone.
function WorkGlyph({ event, t }: { event: FlowEvent; t: Translate }): JSX.Element {
  const work = workOf(event);
  return (
    <span className={`tlc-work-glyph-${work}`} title={t(`work.${work}`)} role="img" aria-label={t(`work.${work}`)}>
      {WORK_GLYPH[work]}
    </span>
  );
}

function IssueLink({ lane, t }: { lane: Lane; t: Translate }): JSX.Element {
  const text = lane.issue ? t('panel.title', { n: lane.issue }) : t('panel.workitem');
  if (!REPOSITORY.test(lane.repository || '') || !Number.isInteger(lane.issue) || lane.issue <= 0) {
    return <span>{text}</span>;
  }
  return (
    <a href={`https://github.com/${lane.repository}/issues/${lane.issue}`} target="_blank" rel="noopener noreferrer" title={t('issue.link', { n: lane.issue })}>
      {text}
    </a>
  );
}

// One short line under the issue number: where the work is or why it ended
// (legacy laneSummary).
function laneSummary(lane: Lane, nowMs: number, t: Translate): string {
  if (lane.classification === 'delivered') return t('sum.merged', { d: dur(lane.deliveryMs) });
  if (lane.final) return `${stageName(t, lane.final.stage)} · ${lane.final.diagnostic || t(`outcome.${lane.final.outcome}`)}`;
  const s = lane.currentSpan;
  if (s && s.outcome === 'waiting') return `${t('queued.for', { stage: stageName(t, s.stage) })} · ${dur(nowMs - s.queuedMs)}`;
  if (s) return `${stageVerb(t, s.stage)} · ${dur(nowMs - (s.startMs || s.queuedMs))}`;
  return t('sum.planned');
}

interface BreakdownPart {
  stage: string;
  wait: boolean;
  ms: number;
  open: boolean;
}

/** The latest attempt as one bar: each stage's queue wait (hatched) and run
 * (solid), in order, proportional to time (legacy renderBreakdown). */
function StageBreakdown({ lane, t, theme }: { lane: Lane; t: Translate; theme: 'light' | 'dark' }): JSX.Element | null {
  const colors = stageColors(theme);
  const attempt = lane.attempts || 0;
  const spans = lane.spans
    .filter((s: LaneSpan) => !INSTANT_STAGES.has(s.stage) && s.stage !== 'admission' && (s.attempt || 0) === attempt && s.startMs !== null)
    .sort((a, b) => a.queuedMs - b.queuedMs);
  if (!spans.length) return null;
  const parts: BreakdownPart[] = [];
  let prevEnd: number | null = null;
  for (const s of spans) {
    const queued = prevEnd !== null && prevEnd < s.queuedMs ? prevEnd : s.queuedMs;
    const wait = Math.max(0, (s.startMs || 0) - queued);
    const run = Math.max(0, s.drawEndMs - (s.startMs || 0));
    if (wait > 0) parts.push({ stage: s.stage, wait: true, ms: wait, open: false });
    parts.push({ stage: s.stage, wait: false, ms: run, open: s.open });
    prevEnd = Math.max(prevEnd || 0, s.drawEndMs);
  }
  const total = parts.reduce((n, p) => n + p.ms, 0);
  if (total <= 0) return null;
  const label = (p: BreakdownPart) =>
    `${p.wait ? t('bd.waitfor', { stage: stageName(t, p.stage) }) : stageName(t, p.stage)} ${dur(p.ms)}`;
  const top = parts.reduce((a, b) => (b.ms > a.ms ? b : a), parts[0]);
  return (
    <div className="tlc-bd">
      <div className="tlc-bd-head">
        <span className="tlc-bd-title">{t('bd.title')}</span>
        <span className="tlc-bd-sub">
          {(attempt ? `${t('bd.attempt', { n: attempt })} · ` : '') + dur(total)}
        </span>
      </div>
      <div className="tlc-bd-bar" role="img" aria-label={t('bd.aria', { list: parts.map(label).join(', ') })}>
        {parts.map((p, i) => (
          <span
            key={i}
            className={`tlc-bd-seg${p.wait ? ' tlc-bd-wait' : ''}${p.open ? ' tlc-bd-open' : ''}`}
            style={{ flexGrow: p.ms, '--tlc-seg': colors[p.stage] } as React.CSSProperties}
            title={label(p)}
          >
            {!p.wait && p.ms / total > 0.08 ? STAGE_INITIAL[p.stage] : ''}
          </span>
        ))}
      </div>
      <div className="tlc-bd-note">
        {t('bd.bottleneck', {
          what: top.wait ? t('bd.waitfor', { stage: stageName(t, top.stage) }) : stageName(t, top.stage),
          d: dur(top.ms),
          p: Math.round((top.ms / total) * 100),
          total: dur(total)
        })}
      </div>
    </div>
  );
}

function EventRow({ event, t }: { event: TimedFlowEvent; t: Translate }): JSX.Element {
  const details: string[] = [];
  if (event.durationMs) details.push(t('panel.duration', { d: dur(event.durationMs) }));
  if (event.latencyMs) details.push(t('panel.lat', { d: dur(event.latencyMs) }));
  for (const k in event.attributes || {}) details.push(formatAttribute(k, event.attributes![k]));
  details.push(event.component);
  return (
    <>
      <span className="tlc-ev-time" title={utc(event.t)}>{clockMs(event.t, true)}</span>
      <span className="tlc-ev-dot" data-kind={event.kind} aria-hidden="true" />
      <span>
        <WorkGlyph event={event} t={t} />{' '}
        {stageName(t, event.stage) + (event.step ? ` · ${event.step}` : '') + ` — ${kindLabel(t, event.kind)}` + (event.diagnostic ? ` (${event.diagnostic})` : '')}
        <span className="tlc-ev-detail">{details.join(' · ')}</span>
      </span>
    </>
  );
}

function median(values: number[]): number | null {
  if (!values.length) return null;
  const v = values.slice().sort((a, b) => a - b);
  const m = v.length >> 1;
  return v.length % 2 ? v[m] : (v[m - 1] + v[m]) / 2;
}

/** The ordered event list of a lane (legacy renderPanel): grouped by attempt,
 * consecutive successful model calls of one stage collapse into one row. */
function EventList({ lane, t }: { lane: Lane; t: Translate }): JSX.Element {
  const events = lane.events;
  const rows: ReactNode[] = [];
  let group = '';
  for (let i = 0; i < events.length; i++) {
    const e = events[i];
    const g = e.attempt ? t('panel.attempt', { n: e.attempt }) : t('panel.pre');
    if (g !== group) {
      group = g;
      rows.push(<li key={`group-${g}`} className="tlc-group">{g}</li>);
    }
    // Consecutive successful model calls of one stage collapse into one row.
    let j = i;
    const isCall = (o: TimedFlowEvent | undefined) =>
      !!o && o.kind === 'progressed' && o.step === 'model-call' && o.stage === e.stage && o.attempt === e.attempt;
    while (isCall(e) && isCall(events[j + 1])) j++;
    if (j > i) {
      const calls = events.slice(i, j + 1);
      const lat = calls.map((c) => c.latencyMs).filter((v): v is number => !!v);
      const details = [t('panel.until', { t: clockMs(events[j].t, true) })];
      if (lat.length) details.push(t('panel.latency', { p50: dur(median(lat)), max: dur(Math.max(...lat)) }));
      details.push(e.component);
      rows.push(
        <li key={e.id}>
          <span className="tlc-ev-time" title={utc(e.t)}>{clockMs(e.t, true)}</span>
          <span className="tlc-ev-dot" data-kind={e.kind} aria-hidden="true" />
          <span>
            <WorkGlyph event={e} t={t} />{' '}
            {t('panel.calls', { stage: stageName(t, e.stage), n: calls.length, kind: kindLabel(t, 'progressed') })}
            <span className="tlc-ev-detail">{details.join(' · ')}</span>
          </span>
        </li>
      );
      i = j;
    } else {
      rows.push(<li key={e.id}><EventRow event={e} t={t} /></li>);
    }
  }
  return <ol className="tlc-events">{rows}</ol>;
}

function MetaItem({ term, children }: { term: string; children: ReactNode }): JSX.Element {
  return (
    <DescriptionListGroup>
      <DescriptionListTerm>{term}</DescriptionListTerm>
      <DescriptionListDescription>{children}</DescriptionListDescription>
    </DescriptionListGroup>
  );
}

/** The drill-down for one lane: issue link, meta facts, the per-stage time
 * breakdown of the latest attempt and the ordered event list. */
export function LaneDetailPanel(props: {
  lane: Lane;
  nowMs: number;
  onClose: () => void;
  t: Translate;
  theme: 'light' | 'dark';
}): JSX.Element {
  const { lane, nowMs, onClose, t, theme } = props;
  return (
    <Panel variant="bordered" className="tlc-detail">
      <PanelHeader>
        <div className="tlc-detail-head">
          <h2><IssueLink lane={lane} t={t} /></h2>
          <Button variant="plain" aria-label={t('panel.close')} onClick={onClose} data-control="detail-close">×</Button>
        </div>
      </PanelHeader>
      <PanelMain>
        <PanelMainBody>
          <DescriptionList isHorizontal isCompact>
            {lane.repository ? <MetaItem term={t('panel.repo')}>{lane.repository}</MetaItem> : null}
            <MetaItem term={t('panel.status')}>{t(`status.${lane.classification}`)}</MetaItem>
            <MetaItem term={t('panel.now')}>{laneSummary(lane, nowMs, t)}</MetaItem>
            <MetaItem term={t('panel.attempts')}>{String(Math.max(lane.attempts, 1))}</MetaItem>
            {lane.deliveryMs !== null ? <MetaItem term={t('panel.ttd')}>{dur(lane.deliveryMs)}</MetaItem> : null}
            <MetaItem term={t('panel.events')}>{String(lane.events.length)}</MetaItem>
          </DescriptionList>
          <StageBreakdown lane={lane} t={t} theme={theme} />
          <EventList lane={lane} t={t} />
        </PanelMainBody>
      </PanelMain>
    </Panel>
  );
}
