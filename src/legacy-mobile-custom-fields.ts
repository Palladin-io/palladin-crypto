import { z } from 'zod'

const normalizedString = z.string().refine((value) => value === value.normalize('NFC'), 'String must be NFC')
const jsonValue: z.ZodType<unknown> = z.lazy(() => z.union([
  z.string(), z.number().safe(), z.boolean(), z.null(), z.array(jsonValue), z.record(z.string(), jsonValue),
]))

// Mobile releases before CVT-684 wrote `{id: <uuid>, label, kind, value, includeInMemberIndex}`.
// Immutable Entry history still holds those authenticated versions, so reads normalize them
// to the canonical shape while every write path keeps accepting only the canonical schema.
const legacyMobileCustomField = z.object({
  id: z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i),
  label: normalizedString.min(1).max(128),
  kind: normalizedString.min(1).max(64),
  value: jsonValue,
  includeInMemberIndex: z.boolean().optional(),
}).strict().transform(({ id, label, kind, value }) => ({ id: `custom:${id}`, label, type: kind, value }))

export function normalizeLegacyCustomFields(value: unknown): unknown {
  if (typeof value !== 'object' || value === null) return value
  const secret = value as { content?: unknown }
  const content = secret.content as { customFields?: unknown } | undefined
  if (typeof content !== 'object' || content === null || !Array.isArray(content.customFields)) return value
  return {
    ...secret,
    content: {
      ...content,
      customFields: content.customFields.map((field) => {
        const legacy = legacyMobileCustomField.safeParse(field)
        return legacy.success ? legacy.data : field
      }),
    },
  }
}
