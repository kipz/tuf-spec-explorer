export type ReviewStatus =
  | { state: 'unreviewed' }
  | { state: 'reviewed'; by: string; date: string }
  | { state: 'disputed'; note: string }

export type Citation =
  | { kind: 'spec'; anchor: string; excerpt: string; hash?: string }
  | { kind: 'tap'; tap: number; section: string; excerpt: string; hash?: string }

export type Scope = 'spec' | 'client' | 'repository-tooling'

export interface Attacker {
  id: string
  name: string
  capabilities: string[]
  assumedNot: string[]
  source: Citation[]
  review: ReviewStatus
}

export interface Threat {
  id: string
  title: string
  description: string
  specAttack?: string
  attackers: string[]
  introducedBy?: number[]
  source: Citation[]
  review: ReviewStatus
}

export interface AttackPath {
  id: string
  threat: string
  attacker: string
  preconditions: string[]
  steps: Array<{ text: string; blockedBy: string[] }>
  review: ReviewStatus
}

export interface Invariant {
  id: string
  statement: string
  scope: Scope[]
  rationale: string
  threats: string[]
  source: Citation[]
  constraints: string[]
  checkGuidance: { violation: string; evidence: string }
  examples?: Array<{ kind: 'cve' | 'advisory' | 'conformance-test'; ref: string; note: string }>
  introducedBy?: number[]
  review: ReviewStatus
}

export interface InvariantEffect {
  id: string
  kind: 'invariant'
  type: 'added' | 'relaxed' | 'replaced' | 'removed'
  target: string
  taps: number[]
  description: string
  statement?: string
  replacedBy?: string
  source: Citation[]
  review: ReviewStatus
}

export interface ThreatEffect {
  id: string
  kind: 'threat'
  type: 'mitigates' | 'creates' | 'weakens'
  target: string
  taps: number[]
  description: string
  source: Citation[]
  review: ReviewStatus
}

export type Effect = InvariantEffect | ThreatEffect

export interface ThreatModel {
  formatVersion: 1
  specVersion: string
  tapsCommit: string
  specCommit: string
  attackers: Attacker[]
  threats: Threat[]
  attackPaths: AttackPath[]
  invariants: Invariant[]
  effects: Effect[]
  noEffectTaps: Array<{ tap: number; reason: string }>
}
