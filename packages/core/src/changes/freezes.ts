export type FreezeChanges = WorkloadFreeze | WorkloadUnfreeze;

export type FreezeAnswers = Record<FreezeChanges['op'], Frozen>;

export type Frozen = { target: string; frozenAt: string | null };

export type WorkloadFreeze = { op: 'workload.freeze'; target: string; reason: string };

export type WorkloadUnfreeze = { op: 'workload.unfreeze'; target: string };
