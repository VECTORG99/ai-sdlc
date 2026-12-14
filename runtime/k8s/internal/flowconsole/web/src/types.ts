export type Nullable<T> = T | null;

export interface FactoryWindow {
  from?: string;
  to?: string;
  now: string;
  events: number;
  source?: string;
  span?: string;
  truncated?: boolean;
}

export interface FactoryYield {
  flows: number;
  delivered: number;
  failed: number;
  inProgress: number;
  blocked: number;
  terminal: number;
  firstPass: number;
  repairedTerminal: number;
  repairedDelivered: number;
  successRate: Nullable<number>;
  firstPassYield: Nullable<number>;
  repairRecovery: Nullable<number>;
}

export interface FactoryFailure {
  category: string;
  station: string;
  cause: string;
  count: number;
}

export interface FactoryCause {
  station: string;
  cause: string;
}

export interface FactoryEvent {
  id: string;
  time: string;
  stage: string;
  step?: string;
  kind: string;
  diagnostic?: string;
  attempt?: number;
}

export interface FactoryMilestone {
  name: string;
  state: string;
  at?: string;
  attempt?: number;
  diagnostic?: string;
  inferred?: boolean;
  sub?: string;
  module?: string;
  trace?: string;
}

export interface FactoryProgress {
  reached: number;
  total: number;
  current?: string;
  stoppedAt?: string;
  cause?: string;
  attempt?: number;
  repair?: string;
  revision?: string;
  module?: string;
  superseded?: boolean;
  planUnknown?: boolean;
}

export interface FactoryModule {
  module: string;
  state: string;
  milestone: string;
  diagnostic?: string;
  at?: string;
}

export interface FactoryFlow {
  lane: string;
  repository?: string;
  issue?: number;
  outcome: string;
  category: string;
  station: string;
  cause?: string;
  trigger?: FactoryCause;
  state?: string;
  attempts: number;
  repaired?: boolean;
  repairOrigins?: string[];
  interruptions?: number;
  path: string[];
  decided: FactoryEvent;
  first: string;
  last: string;
  leadTimeMs?: number;
  milestones: FactoryMilestone[];
  progress: FactoryProgress;
  modules?: FactoryModule[];
}

export interface FactoryStation {
  station: string;
  work: string;
  measured: boolean;
  completed: number;
  refused: number;
  stopped: number;
  wip: number;
  waits: number;
  waiting: number;
  staleWaiting: number;
  queueP50Ms: Nullable<number>;
  queueP90Ms: Nullable<number>;
  queueTotalMs: number;
  runs: number;
  processingP50Ms: Nullable<number>;
  processingP90Ms: Nullable<number>;
  processingTotalMs: number;
}

export interface FactoryBottleneck {
  station: string;
  metric: string;
  share?: number;
  loadMs?: number;
  wip: number;
  staleWaiting?: number;
}

export interface FactoryBucket {
  start: string;
  count: number;
}

export interface FactoryDelivery {
  id?: string;
  lane: string;
  issue?: number;
  time: string;
  leadTimeMs: number;
  attempt?: number;
}

export interface FactoryLots {
  bucket: string;
  buckets: FactoryBucket[];
  deliveries: FactoryDelivery[];
  count: number;
  leadP50Ms: Nullable<number>;
  leadP90Ms: Nullable<number>;
}

export interface FactoryBlockedModule {
  repository: string;
  module: string;
  since: string;
  incident: string;
  lane: string;
  issue?: number;
}

export interface FactoryIncident {
  id: string;
  time: string;
  lane: string;
  issue?: number;
  attempt?: number;
  station: string;
  kind: string;
  diagnostic: string;
  resolved: boolean;
  resolvedAt?: string;
  module?: string;
  blocking?: boolean;
  drill?: boolean;
  drillRollbackFailed?: boolean;
}

export interface FactoryIncidents {
  total: number;
  open: number;
  items: FactoryIncident[];
  blocked?: FactoryBlockedModule[];
  awaitingApproval?: FactoryBlockedModule[];
}

export interface FactoryDORA {
  windowDays: number;
  deployments: number;
  deploymentFrequency: Nullable<number>;
  productionChanges: number;
  changeFailures: number;
  pendingChanges: number;
  changeFailureRate: Nullable<number>;
  restored: number;
  openFailures: number;
  mttrP50Seconds: Nullable<number>;
  mttrP90Seconds: Nullable<number>;
  leadChanges: number;
  leadUnmeasured: number;
  leadTimeForChangesP50Seconds: Nullable<number>;
  leadTimeForChangesP90Seconds: Nullable<number>;
  drills?: number;
  drillsRolledBack?: number;
}

export interface FactoryDocument {
  version: 'ai-sdlc.flow-factory/v1';
  window: FactoryWindow;
  yield: FactoryYield;
  failures: FactoryFailure[];
  flows: FactoryFlow[];
  stations: FactoryStation[];
  bottleneck?: FactoryBottleneck;
  lots: FactoryLots;
  incidents: FactoryIncidents;
  dora: FactoryDORA;
  outerLoop: boolean;
  productionUrl?: string;
}

/** Response of /api/factory?lane=<lane>: one flow, with the window of its lane's retained events. */
export interface FactoryFlowDocument {
  version: 'ai-sdlc.flow-factory/v1';
  window: FactoryWindow;
  outerLoop: boolean;
  productionUrl?: string;
  flow: FactoryFlow;
}

export interface ConsoleStatus {
  source?: string;
  healthy?: boolean;
  observedAt?: string;
  problem?: string;
}

export interface SnapshotDocument {
  version: string;
  cursor: number;
  next: number;
  more: boolean;
  gap?: boolean;
  status: ConsoleStatus;
  events: unknown[];
}

/** One ai-sdlc.flow-event (v3, with v2/v1 upgraded server-side). */
export interface FlowEvent {
  version: string;
  id: string;
  time: string;
  component: string;
  repository?: string;
  issue?: number;
  workItem?: string;
  attempt?: number;
  stage: string;
  step?: string;
  kind: string;
  work?: string;
  diagnostic?: string;
  durationMs?: number;
  latencyMs?: number;
  attributes?: Record<string, string>;
}

/** One event with its hub cursor, as carried by snapshots and SSE "flows" batches. */
export interface SnapshotElement {
  cursor: number;
  event: FlowEvent;
}

export interface FlowSnapshot {
  version: string;
  cursor: number;
  next: number;
  more: boolean;
  gap?: boolean;
  status: ConsoleStatus;
  events: SnapshotElement[];
}

/** SSE payloads on the /events stream (event name -> JSON payload):
 * - "status": ConsoleStatus
 * - "ready": { cursor: number } — replay finished, live entries follow
 * - "gap": { after: number } — entries after the cursor were evicted
 * - "flows": SnapshotElement[] — SSE id is the batch's last cursor (Last-Event-ID resumes)
 */
export interface StreamReady { cursor: number }
export interface StreamGap { after: number }

export interface WorkSplit {
  modelCalls: number;
  generativeMs: number;
  automatedSteps: number;
  automatedMs: number;
  toolRuns: number;
  activeMs: number;
}

/** Response of /api/work: generative vs automated work distribution. */
export interface WorkDocument {
  version: string;
  overall: WorkSplit;
  lanes: Record<string, WorkSplit>;
}
