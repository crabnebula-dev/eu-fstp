export interface Screen {
  readonly name: string;
  readonly scene: string;
  readonly person: RegExp | null;
  readonly path: string;
}

/** The demo scene of the review stage 1 (`/demo/review`). */
const REVIEW = '/demo/review?stage=stage1';
/** The demo scene of an applicant at stage 2 (`/demo/applicant`). */
const APPLICANT = '/demo/applicant?at=STAGE2';
/** The fresh cell with its first tenant admin (`/demo/reset`). */
const FRESH = '/demo/reset';

export const SCREENS: readonly Screen[] = [
  { name: 'sign-in', scene: REVIEW, person: null, path: '/auth/login' },
  { name: 'coordinator-home', scene: REVIEW, person: /Coordinator C1/, path: '/app/' },
  { name: 'coordinator-mailbox', scene: REVIEW, person: /Coordinator C1/, path: '/app/mailbox' },
  { name: 'reviewer-home', scene: REVIEW, person: /Committee member R1/, path: '/app/' },
  { name: 'programme-manager-home', scene: REVIEW, person: /Programme manager M1/, path: '/app/' },
  { name: 'applicant-home', scene: APPLICANT, person: /synthetic-lead-x(?:-self)?-[0-9a-f]+@e2e\.invalid/, path: '/app/' },
  { name: 'admin-home', scene: FRESH, person: /synthetic-a1-[0-9a-f]+@e2e\.invalid/, path: '/app/' },
  { name: 'admin-onboarding-step', scene: FRESH, person: /synthetic-a1-[0-9a-f]+@e2e\.invalid/, path: '/app/admin/onboarding/organisation' },
  { name: 'admin-onboarding-summary', scene: FRESH, person: /synthetic-a1-[0-9a-f]+@e2e\.invalid/, path: '/app/admin/onboarding/summary' },
];
