/**
 * dsh-skill-link-sentinel bundle entry: registers the packaged
 * `skills/dsh-skill-link-sentinel/SKILL.md` bundle on `ctx.skills`.
 *
 * Zero runtime dependencies on purpose — the frontmatter we need is two
 * keys (`name`, `description`), so a 30-line reader beats pulling in YAML.
 * The actual auditing work happens in Python under `skills/.../scanner/`,
 * launched through `scripts/run.ps1` / `scripts/run.sh`.
 *
 * @module dsh-skill-link-sentinel
 */

import { readdir, readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const BUNDLED_SKILL_RANK = 600
const SKILL_NAME = /^[a-z0-9]+(?:-[a-z0-9]+)*$/
const PROVIDER_NAME = 'dsh-skill-link-sentinel'
const SKILLS_ROOT = fileURLToPath(new URL('./skills/', import.meta.url))

export const name = 'dsh-skill-link-sentinel'
export const inject = ['skills']

export function apply(ctx) {
  ctx.skills.registerProvider(() => ({
    name: PROVIDER_NAME,
    async list(options) {
      options?.signal?.throwIfAborted()
      const listed = await loadSkills(options?.signal)
      options?.signal?.throwIfAborted()
      return listed.map(toCandidate)
    },
    async get(candidate, options) {
      options?.signal?.throwIfAborted()
      const listed = await loadSkills(options?.signal)
      const skill = listed.find((entry) => entry.name === candidate.name)
      return skill === undefined ? undefined : toDefinition(skill)
    },
  }))
}

async function loadSkills(signal) {
  const entries = await readdir(SKILLS_ROOT, { withFileTypes: true, signal })
  const skills = []
  for (const entry of entries) {
    if (!entry.isDirectory() && !entry.isSymbolicLink()) continue
    signal?.throwIfAborted()
    const directory = join(SKILLS_ROOT, entry.name)
    const skillFile = join(directory, 'SKILL.md')
    // One malformed entry must not hide every other skill. A directory without
    // SKILL.md (or with frontmatter this reader cannot parse) used to throw out
    // of the whole loop, so provider.list() rejected and the bundle registered
    // zero skills — a single stray directory silently disabled the plugin.
    // Skip the bad entry, keep the good ones, and say what was skipped.
    let parsed
    try {
      parsed = parseSkill(await readFile(skillFile, 'utf8'), directory, skillFile)
    } catch (err) {
      if (signal?.aborted) throw err
      console.warn(`${PROVIDER_NAME}: skipping ${skillFile}: ${err?.message ?? err}`)
      continue
    }
    if (parsed !== undefined) skills.push(parsed)
  }
  return [...skills].sort((left, right) => left.name.localeCompare(right.name))
}

function parseSkill(raw, directory, skillFile) {
  const parsed = parseFrontmatter(raw)
  if (parsed === undefined) return undefined
  const data = parsed.data
  const skillName = typeof data.name === 'string' ? data.name.trim() : undefined
  const description = typeof data.description === 'string' ? data.description.trim() : undefined
  if (skillName === undefined || description === undefined) {
    throw new Error(`${PROVIDER_NAME}: ${skillFile} frontmatter requires name and description`)
  }
  if (!SKILL_NAME.test(skillName)) {
    throw new Error(`${PROVIDER_NAME}: invalid skill name "${skillName}"`)
  }
  return {
    name: skillName,
    description,
    invocation: {
      modelInvocable: data['disable-model-invocation'] !== true,
      userInvocable: data['user-invocable'] !== false,
    },
    provider: PROVIDER_NAME,
    source: 'bundled',
    resourceBase: { kind: 'directory', path: directory },
    rank: BUNDLED_SKILL_RANK,
    locator: skillFile,
    path: skillFile,
    content: parsed.body.trim(),
  }
}

/**
 * Minimal YAML frontmatter reader for the two keys we care about.
 * Handles plain scalars, quoted scalars, and `|` / `>` block scalars.
 */
function parseFrontmatter(raw) {
  const firstLineEnd = raw.indexOf('\n')
  if (firstLineEnd < 0) return undefined
  if (raw.slice(0, firstLineEnd).replace(/\r$/, '') !== '---') return undefined

  const start = firstLineEnd + 1
  const closing = findClosingFrontmatter(raw, start)
  if (closing === undefined) return undefined

  const data = readSimpleYaml(raw.slice(start, closing.start))
  if (data === undefined) return undefined
  return { data, body: raw.slice(closing.bodyStart) }
}

function findClosingFrontmatter(raw, start) {
  let lineStart = start
  while (lineStart <= raw.length) {
    const nextNewline = raw.indexOf('\n', lineStart)
    const lineEnd = nextNewline < 0 ? raw.length : nextNewline
    if (raw.slice(lineStart, lineEnd).replace(/\r$/, '') === '---') {
      return { start: lineStart, bodyStart: nextNewline < 0 ? raw.length : nextNewline + 1 }
    }
    if (nextNewline < 0) return undefined
    lineStart = nextNewline + 1
  }
}

function unquote(value) {
  const trimmed = value.trim()
  if (trimmed.length >= 2) {
    const first = trimmed[0]
    const last = trimmed[trimmed.length - 1]
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
      return trimmed.slice(1, -1)
    }
  }
  return trimmed
}

function readSimpleYaml(block) {
  const data = {}
  const lines = block.split('\n')
  let index = 0
  while (index < lines.length) {
    const line = lines[index].replace(/\r$/, '')
    index += 1
    if (line.trim() === '' || line.trimStart().startsWith('#')) continue
    // Only top-level keys matter to us; nested blocks belong to other keys.
    if (/^\s/.test(line)) continue
    const match = /^([A-Za-z0-9_.-]+):(.*)$/.exec(line)
    if (match === null) continue
    const key = match[1]
    const rest = match[2].trim()

    if (rest === '|' || rest === '>' || rest === '|-' || rest === '>-') {
      const folded = rest.startsWith('>')
      const collected = []
      while (index < lines.length) {
        const next = lines[index].replace(/\r$/, '')
        if (next.trim() !== '' && !/^\s/.test(next)) break
        collected.push(next)
        index += 1
      }
      while (collected.length > 0 && collected[collected.length - 1].trim() === '') collected.pop()
      const indent = Math.min(
        ...collected
          .filter((entry) => entry.trim() !== '')
          .map((entry) => entry.length - entry.trimStart().length),
      )
      const body = collected
        .map((entry) => (entry.trim() === '' ? '' : entry.slice(Number.isFinite(indent) ? indent : 0)))
        .join('\n')
      data[key] = folded ? body.replace(/\n(?!\n)/g, ' ') : body
      continue
    }

    if (rest === '') continue
    const isQuoted =
      rest.length >= 2 &&
      ((rest[0] === '"' && rest[rest.length - 1] === '"') ||
        (rest[0] === "'" && rest[rest.length - 1] === "'"))
    if (!isQuoted && /^(?:true|false)$/i.test(rest)) {
      data[key] = rest.toLowerCase() === 'true'
      continue
    }
    data[key] = unquote(rest)
  }
  return data
}

function toCandidate(skill) {
  return {
    name: skill.name,
    description: skill.description,
    invocation: skill.invocation,
    provider: skill.provider,
    source: skill.source,
    resourceBase: skill.resourceBase,
    rank: skill.rank,
    locator: skill.locator,
    path: skill.path,
  }
}

function toDefinition(skill) {
  return {
    name: skill.name,
    description: skill.description,
    invocation: skill.invocation,
    provider: skill.provider,
    source: skill.source,
    resourceBase: skill.resourceBase,
    path: skill.path,
    content: skill.content,
  }
}
