// SCR-16 Administration (Users) (docs/09 section 5, FR-172): users table with Create and Edit. PUBLISHER requires a
// publisher; an administrator cannot disable their own account (the backend enforces it: BLK-AUTH-008).
import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api, ApiError, type Schemas } from "../api/client";
import { forensicKeys, useUsers } from "../api/forensics";
import { usePublishers } from "../api/hooks";
import { useAuth } from "../auth/AuthContext";
import { Empty, ErrorCard, Modal, Skeleton, StatusBadge } from "../components/ui";
import { localTime } from "../domain/format";

type UserRow = Schemas["UserRecordOut"];
const ROLES = ["SYSTEM_ADMINISTRATOR", "SECURITY_ADMINISTRATOR", "PUBLISHER", "FORENSIC_INVESTIGATOR"];

export function AdminUsers() {
  const users = useUsers();
  const [editing, setEditing] = useState<UserRow | "new" | null>(null);
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold">Users</h1>
        <button
          type="button"
          className="rounded bg-blue-700 px-3 py-1.5 text-sm text-white"
          onClick={() => setEditing("new")}
        >
          Create user
        </button>
      </div>
      {users.isPending && <Skeleton rows={4} />}
      {users.isError && <ErrorCard error={users.error} onRetry={() => void users.refetch()} />}
      {users.data && users.data.items.length === 0 && <Empty>No users.</Empty>}
      {users.data && users.data.items.length > 0 && (
        <div className="overflow-x-auto rounded border bg-white">
          <table className="w-full text-sm" data-testid="users-table">
            <thead className="bg-slate-50 text-left text-xs uppercase text-slate-500">
              <tr>
                <th className="p-2">Username</th>
                <th className="p-2">Display name</th>
                <th className="p-2">Role</th>
                <th className="p-2">Publisher</th>
                <th className="p-2">Active</th>
                <th className="p-2">Last login</th>
                <th className="p-2" />
              </tr>
            </thead>
            <tbody>
              {users.data.items.map((u) => (
                <tr key={u.id} className="border-t" data-user={u.username}>
                  <td className="p-2 font-mono">{u.username}</td>
                  <td className="p-2">{u.displayName}</td>
                  <td className="p-2">{u.role}</td>
                  <td className="p-2">{u.publisherId ?? "—"}</td>
                  <td className="p-2">
                    <StatusBadge value={u.isActive ? "ACTIVE" : "DISABLED"} />
                  </td>
                  <td className="p-2 text-xs">{localTime(u.lastLoginAt)}</td>
                  <td className="p-2">
                    <button type="button" className="text-blue-700 underline" onClick={() => setEditing(u)}>
                      Edit
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {editing && <UserModal user={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
    </div>
  );
}

function UserModal({ user, onClose }: { user: UserRow | null; onClose: () => void }) {
  const { session } = useAuth();
  const client = useQueryClient();
  const publishers = usePublishers();
  const self = user?.id === session!.user.id;
  const [form, setForm] = useState({
    username: user?.username ?? "",
    displayName: user?.displayName ?? "",
    password: "",
    role: user?.role ?? "FORENSIC_INVESTIGATOR",
    publisherId: user?.publisherId ?? "",
    isActive: user?.isActive ?? true,
  });
  const [error, setError] = useState<unknown>(null);
  const needsPublisher = form.role === "PUBLISHER";
  const valid =
    form.displayName.trim() &&
    (user || (form.username.trim() && form.password.length >= 12)) &&
    (!needsPublisher || form.publisherId) &&
    (!form.password || form.password.length >= 12);
  const save = async () => {
    try {
      const publisherId = needsPublisher ? form.publisherId : null;
      if (user) {
        await api(`/users/${user.id}`, {
          method: "PATCH",
          body: {
            displayName: form.displayName,
            role: form.role,
            publisherId,
            isActive: form.isActive,
            ...(form.password ? { password: form.password } : {}),
          },
        });
      } else {
        await api("/users", {
          method: "POST",
          body: {
            username: form.username,
            displayName: form.displayName,
            password: form.password,
            role: form.role,
            publisherId,
          },
        });
      }
      await client.invalidateQueries({ queryKey: forensicKeys.users });
      onClose();
    } catch (e) {
      setError(e instanceof ApiError ? e : String(e));
    }
  };
  return (
    <Modal title={user ? `Edit ${user.username}` : "Create user"} onClose={onClose}>
      <div className="space-y-2 text-sm">
        {!user && (
          <input
            name="username"
            className="w-full rounded border px-2 py-1"
            placeholder="Username"
            value={form.username}
            onChange={(e) => setForm({ ...form, username: e.target.value })}
          />
        )}
        <input
          name="displayName"
          className="w-full rounded border px-2 py-1"
          placeholder="Display name"
          value={form.displayName}
          onChange={(e) => setForm({ ...form, displayName: e.target.value })}
        />
        <input
          name="password"
          type="password"
          className="w-full rounded border px-2 py-1"
          placeholder={user ? "New password (optional, ≥ 12)" : "Password (≥ 12)"}
          value={form.password}
          onChange={(e) => setForm({ ...form, password: e.target.value })}
        />
        <select
          name="role"
          className="w-full rounded border px-2 py-1"
          value={form.role}
          onChange={(e) => setForm({ ...form, role: e.target.value })}
        >
          {ROLES.map((r) => (
            <option key={r}>{r}</option>
          ))}
        </select>
        {needsPublisher && (
          <select
            name="publisherId"
            className="w-full rounded border px-2 py-1"
            value={form.publisherId}
            onChange={(e) => setForm({ ...form, publisherId: e.target.value })}
          >
            <option value="">Publisher…</option>
            {(publishers.data?.items ?? []).map((p) => (
              <option key={p.publisherId} value={p.publisherId}>
                {p.publisherId} {p.name}
              </option>
            ))}
          </select>
        )}
        {user && (
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={form.isActive}
              disabled={self}
              onChange={(e) => setForm({ ...form, isActive: e.target.checked })}
            />
            Active {self ? "(you cannot disable your own account)" : ""}
          </label>
        )}
        {error !== null && <ErrorCard error={error} />}
        <div className="flex justify-end">
          <button
            type="button"
            className="rounded bg-blue-700 px-3 py-1.5 text-white disabled:opacity-40"
            disabled={!valid}
            onClick={() => void save()}
          >
            Save
          </button>
        </div>
      </div>
    </Modal>
  );
}
