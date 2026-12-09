/**
 * Maps a raw MongoDB `user` document to the safe shape the admin console
 * renders. Only real database fields are returned: `_id` becomes `id`, and a
 * missing plan stays `null` instead of being guessed as "free".
 */

export function normalizePlan(value) {
  return value === 'premium' || value === 'free' ? value : null;
}

export function toAdminUser(document) {
  return {
    id: document._id.toString(),
    name: document.name ?? null,
    email: document.email ?? null,
    image: document.image ?? null,
    role: document.role ?? null,
    isBlocked: document.isBlocked === true,
    businessName: document.businessName ?? null,
    plan: normalizePlan(document.plan),
    createdAt:
      document.createdAt instanceof Date
        ? document.createdAt.toISOString()
        : (document.createdAt ?? null),
  };
}
