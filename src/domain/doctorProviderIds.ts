/** Provider IDs accepted by both doctor and remediation guidance. */
export const DOCTOR_PROVIDER_IDS = ["radare2"] as const;
export type DoctorProviderId = (typeof DOCTOR_PROVIDER_IDS)[number];

export const isDoctorProviderId = (
  providerId: string,
): providerId is DoctorProviderId =>
  DOCTOR_PROVIDER_IDS.some((id) => id === providerId);
