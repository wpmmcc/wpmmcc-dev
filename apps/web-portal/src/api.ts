export const DEFAULT_CLOUD_API =
  import.meta.env.VITE_CLOUD_API_URL || "http://127.0.0.1:8787";

export interface PortalTemplateItem {
  id: string;
  owner_user_id: string;
  slug: string;
  name: string;
  profile: string;
  visibility: string;
  latest_version: string;
  status: string;
  description: string;
  created_at: string;
}

export interface PortalMe {
  user_id: string;
  email: string;
  is_paid_member: boolean;
  membership_expires_at: string | null;
  published_templates_count: number;
  published_templates_limit: number;
  shared_projects_count: number;
  shared_projects_limit: number;
  max_members_per_project: number;
  relay_included_gb: number;
  relay_topup_gb: number;
  relay_remaining_gb: number;
  relay_max_mbps: number;
}

export interface PortalSharedProject {
  shared_project_id: string;
  owner_user_id: string;
  name: string;
  created_at: string;
  my_role: string;
}

export async function apiRequest<T>(
  baseUrl: string,
  path: string,
  token: string | null,
  init?: RequestInit
): Promise<T> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(init?.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  const resp = await fetch(`${baseUrl.replace(/\/$/, "")}${path}`, {
    ...init,
    headers,
  });
  const data = await resp.json();
  if (!resp.ok || data.ok === false) {
    throw new Error(data.error || `HTTP ${resp.status}`);
  }
  return data as T;
}
