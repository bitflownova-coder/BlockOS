// UI visibility mirror of docs/10 section 3. The backend is the enforcement point; this only hides elements.
export type Role = "SYSTEM_ADMINISTRATOR" | "SECURITY_ADMINISTRATOR" | "PUBLISHER" | "FORENSIC_INVESTIGATOR";

export interface ScreenDef {
  id: string;
  path: string;
  label: string;
  roles: Role[];
  available: boolean; // false = arrives in a later milestone (hidden from navigation)
}

const ALL: Role[] = ["SYSTEM_ADMINISTRATOR", "SECURITY_ADMINISTRATOR", "PUBLISHER", "FORENSIC_INVESTIGATOR"];

export const SCREENS: ScreenDef[] = [
  { id: "SCR-02", path: "/", label: "Security Center", roles: ALL, available: true },
  { id: "SCR-06", path: "/trust-graph", label: "Trust Graph", roles: ALL, available: true },
  { id: "SCR-03", path: "/publishers", label: "Publishers", roles: ALL, available: true },
  { id: "SCR-04", path: "/software", label: "Software", roles: ALL, available: true },
  {
    id: "SCR-05",
    path: "/approvals",
    label: "Approvals",
    roles: ["SECURITY_ADMINISTRATOR", "PUBLISHER"],
    available: true,
  },
  {
    id: "SCR-11",
    path: "/alerts",
    label: "Alerts",
    roles: ["SYSTEM_ADMINISTRATOR", "SECURITY_ADMINISTRATOR", "FORENSIC_INVESTIGATOR"],
    available: true,
  },
  {
    id: "SCR-17",
    path: "/verifications",
    label: "Verifications",
    roles: ["SYSTEM_ADMINISTRATOR", "SECURITY_ADMINISTRATOR", "FORENSIC_INVESTIGATOR"],
    available: true,
  },
  {
    id: "SCR-09",
    path: "/devices",
    label: "Devices",
    roles: ["SYSTEM_ADMINISTRATOR", "SECURITY_ADMINISTRATOR", "FORENSIC_INVESTIGATOR"],
    available: true,
  },
  {
    id: "SCR-12",
    path: "/investigations",
    label: "Investigations",
    roles: ["SECURITY_ADMINISTRATOR", "FORENSIC_INVESTIGATOR"],
    available: true,
  },
  {
    id: "SCR-15",
    path: "/audit",
    label: "Audit Timeline",
    roles: ["SYSTEM_ADMINISTRATOR", "SECURITY_ADMINISTRATOR", "FORENSIC_INVESTIGATOR"],
    available: true,
  },
  {
    id: "SCR-19",
    path: "/reports",
    label: "Reports",
    roles: ["SECURITY_ADMINISTRATOR", "FORENSIC_INVESTIGATOR"],
    available: true,
  },
  {
    id: "SCR-18",
    path: "/explorer",
    label: "Explorer",
    roles: ALL,
    available: true,
  },
  {
    id: "SCR-16",
    path: "/admin/users",
    label: "Users",
    roles: ["SYSTEM_ADMINISTRATOR"],
    available: true,
  },
  {
    id: "SCR-10",
    path: "/devices/enrolment",
    label: "Device Enrolment",
    roles: ["SYSTEM_ADMINISTRATOR"],
    available: true,
  },
];

export const can = {
  registerPublisher: (role: Role) => role === "SECURITY_ADMINISTRATOR",
  approveRelease: (role: Role) => role === "SECURITY_ADMINISTRATOR",
  revokeRelease: (role: Role) => role === "SECURITY_ADMINISTRATOR",
  decideEnrolment: (role: Role) => role === "SYSTEM_ADMINISTRATOR",
  disableDevice: (role: Role) => role === "SYSTEM_ADMINISTRATOR",
  acknowledgeAlert: (role: Role) => role === "SECURITY_ADMINISTRATOR" || role === "SYSTEM_ADMINISTRATOR",
  resolveAlert: (role: Role) => role === "SECURITY_ADMINISTRATOR",
  viewHeartbeats: (role: Role) => role === "SYSTEM_ADMINISTRATOR",
  manageInvestigations: (role: Role) => role === "FORENSIC_INVESTIGATOR",
  viewProofs: (role: Role) => role === "FORENSIC_INVESTIGATOR" || role === "SECURITY_ADMINISTRATOR",
  // SCR-14 / API-FOR-06: investigators and security administrators only (docs/10 section 3, ADR-003)
  viewForensicRuns: (role: Role) => role === "FORENSIC_INVESTIGATOR" || role === "SECURITY_ADMINISTRATOR",
  manageUsers: (role: Role) => role === "SYSTEM_ADMINISTRATOR",
};

export function screenAllowed(path: string, role: Role): boolean {
  const screen = SCREENS.find((s) => s.path === path);
  return !screen || screen.roles.includes(role);
}
