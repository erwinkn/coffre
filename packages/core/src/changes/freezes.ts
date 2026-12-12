export type FreezeChanges = WorkloadFreeze | WorkloadUnfreeze;

export type FreezeAnswers = {
  'workload.freeze': Frozen;
  'workload.unfreeze': Frozen;
};

export type Frozen = { target: string; frozenAt: string | null };

export type WorkloadFreeze = { op: 'workload.freeze'; target: string; reason: string };

export type WorkloadUnfreeze = { op: 'workload.unfreeze'; target: string };
