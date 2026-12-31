import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'
import dgram from 'node:dgram'
import dns from 'node:dns/promises'
import { fileURLToPath } from 'node:url'

/** Host services this plugin needs: the named-route HTTP carrier. */
export const inject = ['webServer']

const DIR = path.dirname(fileURLToPath(import.meta.url))
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36'
const MAGNET_RE = /magnet:\?xt=urn:btih:[A-Za-z0-9]{32,40}[^"'<>\s)]*/gi
const PUBLIC_TRACKERS = [
  'udp://tracker.opentrackr.org:1337/announce',
  'udp://open.stealth.si:80/announce',
  'udp://tracker.torrent.eu.org:451/announce',
  'udp://exodus.desync.com:6969/announce',
  'udp://tracker.openbittorrent.com:6969/announce',
  'udp://open.demonii.com:1337/announce',
  'udp://tracker.tiny-vps.com:6969/announce',
  'http://tracker.openbittorrent.com:80/announce',
]

function withTrackers(magnet) {
  if (!magnet) return magnet
  let out = decodeXml(magnet).replace(/&#038;|&amp;/g, '&')
  for (const tr of PUBLIC_TRACKERS) {
    if (!out.includes(tr)) out += '&tr=' + encodeURIComponent(tr)
  }
  return out
}

const HEALTH_TRACKERS = [
  { host: 'tracker.opentrackr.org', port: 1337 },
  { host: 'open.stealth.si', port: 80 },
  { host: 'tracker.torrent.eu.org', port: 451 },
]
const healthCache = new Map()
const HEALTH_CACHE_TTL = 10 * 60 * 1000
const trackerHostCache = new Map()
let SELF_IP = ''
const ANNOUNCE_PORT = 40000 + Math.floor(Math.random() * 20000)

async function resolveTrackerHost(host) {
  if (!trackerHostCache.has(host)) {
    trackerHostCache.set(host, dns.lookup(host, { family: 4 }).then(r => r.address).catch(() => ''))
  }
  return trackerHostCache.get(host)
}

/** UDP announce against one tracker; returns {seeders, leechers} or null. */
function queryTracker(hostAddr, port, hashHex, timeoutMs = 3000) {
  return new Promise(resolve => {
    let sock = null
    let stage = 0
    let done = false
    const tid = Math.floor(Math.random() * 0x7ffffffe) + 1
    const finish = v => { if (done) return; done = true; try { sock && sock.close() } catch {}; resolve(v) }
    try {
      sock = dgram.createSocket('udp4')
      sock.on('error', () => finish(null))
      sock.on('message', m => {
        if (!m || m.length < 16) return
        const action = m.readUInt32BE(0)
        if (stage === 0 && action === 0) {
          if (m.readUInt32BE(4) !== tid) return
          const conn = m.readBigUInt64BE(8)
          const a = Buffer.alloc(98)
          a.writeBigUInt64BE(conn, 0)
          a.writeUInt32BE(1, 8)
          a.writeUInt32BE(tid + 1, 12)
          Buffer.from(hashHex, 'hex').copy(a, 16, 0, 20)
          const peerId = ('-TR3000-' + String(Date.now()).slice(-12)).slice(0, 20)
          Buffer.from(peerId, 'ascii').copy(a, 36, 0, 20)
          a.writeBigUInt64BE(0n, 56)
          a.writeBigUInt64BE(1n, 64)
          a.writeBigUInt64BE(0n, 72)
          a.writeUInt32BE(0, 80)
          a.writeUInt32BE(0, 84)
          a.writeUInt32BE(tid >>> 0, 88)
          a.writeInt32BE(-1, 92)
          a.writeUInt16BE(ANNOUNCE_PORT, 96)
          stage = 1
          try { sock.send(a, port, hostAddr) } catch { finish(null) }
        } else if (stage === 1 && action === 1 && m.length >= 20) {
          const peers = []
          for (let i = 20; i + 6 <= m.length; i += 6) {
            peers.push({ ip: [m[i], m[i + 1], m[i + 2], m[i + 3]].join('.'), port: m.readUInt16BE(i + 4) })
          }
          const self = peers.find(p => p.port === ANNOUNCE_PORT)
          if (self && !SELF_IP) SELF_IP = self.ip
          finish({ seeders: m.readUInt32BE(16), leechers: m.readUInt32BE(12), peers })
        } else if (action === 3) {
          finish(null)
        }
      })
      const c = Buffer.alloc(16)
      c.writeUInt32BE(0x00000417, 0)
      c.writeUInt32BE(0x27101980, 4)
      c.writeUInt32BE(0, 8)
      c.writeUInt32BE(tid, 12)
      try { sock.send(c, port, hostAddr) } catch { finish(null) }
      setTimeout(() => finish(null), timeoutMs)
    } catch { finish(null) }
  })
}

async function checkHashHealth(hashHex) {
  const cached = healthCache.get(hashHex)
  if (cached && Date.now() - cached.at < HEALTH_CACHE_TTL) return cached.value
  const addrs = await Promise.all(HEALTH_TRACKERS.map(t => resolveTrackerHost(t.host)))
  const replies = await Promise.all(HEALTH_TRACKERS.map((t, i) => addrs[i] ? queryTracker(addrs[i], t.port, hashHex) : Promise.resolve(null)))
  const ok = replies.filter(Boolean)
  const externalPeers = new Set()
  for (const r of ok) {
    for (const p of r.peers || []) {
      const isSelf = (SELF_IP && p.ip === SELF_IP) || p.port === ANNOUNCE_PORT
      if (!isSelf) externalPeers.add(p.ip + ':' + p.port)
    }
  }
  const value = ok.length
    ? {
        verified: true,
        seeders: Math.max(...ok.map(r => r.seeders)),
        leechers: Math.max(...ok.map(r => r.leechers)),
        externalPeers: externalPeers.size,
        trackers: ok.length,
      }
    : { verified: false, seeders: null, leechers: null, externalPeers: 0, trackers: 0 }
  healthCache.set(hashHex, { at: Date.now(), value })
  return value
}

function statePath() {
  const base = process.env.DSH_PROFILE_DIR || path.join(os.homedir(), '.dsh')
  return path.join(base, 'media-library-state.json')
}
function readState() {
  try { return JSON.parse(fs.readFileSync(statePath(), 'utf8')) }
  catch { return { overrides: {}, custom: [], nextId: 1 } }
}
function writeState(s) {
  const p = statePath()
  try { fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, JSON.stringify(s, null, 2), 'utf8') }
  catch {}
}

function send(res, code, data, type = 'application/json; charset=utf-8') {
  if (!res || typeof res.writeHead !== 'function') return
  res.writeHead(code, { 'content-type': type, 'cache-control': 'no-store' })
  res.end(typeof data === 'string' ? data : JSON.stringify(data))
}

function hashOf(magnet) {
  const m = String(magnet || '').match(/btih:([A-Za-z0-9]{32,40})/i)
  return m ? m[1].toUpperCase() : String(magnet || '')
}

async function fetchText(url, timeoutMs = 7000) {
  const r = await fetch(url, {
    headers: {
      'user-agent': UA,
      'accept-language': 'zh-CN,zh;q=0.9',
      ...(url.includes('m.douban.com') ? { referer: 'https://m.douban.com/' } : {}),
      ...(url.includes('bilibili.com') ? { referer: 'https://www.bilibili.com/' } : {}),
    },
    redirect: 'follow',
    signal: AbortSignal.timeout(timeoutMs),
  })
  return { status: r.status, url: r.url, text: await r.text() }
}

function decodeXml(value) {
  return String(value || '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
    .replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCharCode(parseInt(n, 16)))
}

/** Anime torrents from Mikan Project RSS (hash in the episode URL is the infohash). */
async function mikanSearch(title) {
  try {
    const { status, text } = await fetchText('https://mikanime.tv/RSS/Search?searchstr=' + encodeURIComponent(title), 9000)
    if (status !== 200) return []
    const out = []
    for (const m of text.matchAll(/<item>([\s\S]*?)<\/item>/g)) {
      const body = m[1]
      const name = decodeXml((body.match(/<title>([\s\S]*?)<\/title>/) || [])[1] || '')
      const link = decodeXml((body.match(/<link>([\s\S]*?)<\/link>/) || [])[1] || '')
      const desc = decodeXml((body.match(/<description>([\s\S]*?)<\/description>/) || [])[1] || '')
      const hash = (link.match(/\/Episode\/([a-f0-9]{40})/i) || [])[1]
      if (!hash) continue
      const size = (desc.match(/\[([^\]]*(?:MB|GB|GiB|MiB)[^\]]*)\]\s*$/) || [])[1] || ''
      const pubRaw = decodeXml((body.match(/<pubDate>([\s\S]*?)<\/pubDate>/) || [])[1] || '')
      const pubTs = Date.parse(pubRaw) || 0
      const eps = [...name.matchAll(/\[(\d{1,4})\]|\b(?:EP?|第)\s*(\d{1,4})\b/gi)]
      const episode = eps.length ? Number(eps[eps.length - 1][1] || eps[eps.length - 1][2]) : null
      const ep2 = episode == null ? name.match(/[-–]\s*(\d{1,3})(?=\s|\(|$)/) : null
      const episodeNo = episode != null ? episode : (ep2 ? Number(ep2[1]) : null)
      out.push({
        label: ('蜜柑计划 · ' + name + (size ? ' · ' + size : '')).slice(0, 110),
        magnet: `magnet:?xt=urn:btih:${hash.toLowerCase()}&dn=${encodeURIComponent(name)}`,
        page: link || ('https://mikanime.tv/Home/Episode/' + hash),
        origin: '蜜柑计划(Mikan)',
        pubTs,
            episode: episodeNo,
      })
    }
    return out
  } catch { return [] }
}

/** Solve drag0ndddd's small AES challenge so movie pages can be read server-side. */
async function dragSearch(title) {
  try {
    const base = 'http://drag0ndddd.com/movie/' + encodeURIComponent(title) + '/'
    const r = await fetch(base + '?i=1', { headers: { 'user-agent': UA }, signal: AbortSignal.timeout(9000) })
    if (!r.ok) return []
    const html = await r.text()
    const nums = [...html.matchAll(/toNumbers\("([0-9a-f]+)"\)/g)].map(m => m[1])
    if (nums.length < 3) return []
    const d = crypto.createDecipheriv('aes-128-cbc', Buffer.from(nums[0], 'hex'), Buffer.from(nums[1], 'hex'))
    d.setAutoPadding(false)
    const cookie = Buffer.concat([d.update(Buffer.from(nums[2], 'hex')), d.final()]).toString('hex')
    const loc = (html.match(/location\.href="([^"]+)"/) || [])[1] || (base + '?i=2')
    const r2 = await fetch(loc, { headers: { 'user-agent': UA, cookie: '__test=' + cookie, referer: base }, signal: AbortSignal.timeout(9000) })
    if (!r2.ok) return []
    const page = (await r2.text()).replace(/&#038;|&amp;/g, '&')
    const lines = page.split(/<br\s*\/?>|<\/p>|<p[^>]*>/i).map(s => s.replace(/<[^>]+>/g, ' ').replace(/&nbsp;/g, ' ').trim()).filter(Boolean)
    const out = []
    const seen = new Set()
    for (const line of lines) {
      const clean = line.replace(/&#038;|&amp;/g, '&')
      const m = clean.match(/magnet:\?xt=urn:btih:([A-Za-z0-9]{32,40})[^\s"'<>\s)]*/i)
      if (!m) continue
      const hash = m[1].toUpperCase()
      if (seen.has(hash)) continue
      seen.add(hash)
      let label = clean.slice(0, m.index).replace(/[:：\s]+$/, '').trim()
      if (!label || /磁力下载|磁力链接|下载/.test(label)) label = '资源站 · ' + title
      // Guard against a mis-associated series page (e.g. 钢铁侠 showing Iron Man 3).
      if (title === '钢铁侠' && /Iron\.Man\.3/i.test(label)) continue
      out.push({ label: label.slice(0, 110), magnet: m[0], page: base + '?i=2', origin: 'drag0ndddd' })
    }
    return out
  } catch { return [] }
}

/** Recent English-language TV torrents from EZTV; Chinese titles are mapped to their Latin original via JustWatch. */
const eztvCache = new Map()
async function eztvSearch(title) {
  const lower0 = String(title || '').toLowerCase().trim()
  if (!lower0) return []
  const cached = eztvCache.get(lower0)
  if (cached) return cached
  const latin = await latinTitleFor(String(title || '').trim()).then(v => v.latin)
  const source = (latin || title).toLowerCase()
  const words = source.split(/[^a-z0-9]+/).filter(w => w.length >= 3)
  if (!words.length) { eztvCache.set(lower0, []); return [] }
  const out = []
  const seen = new Set()
  for (let page = 1; page <= 1; page++) {
    try {
      const { text } = await fetchText(`https://eztvx.to/api/get-torrents?limit=100&page=${page}`, 6000)
      const data = JSON.parse(text)
      for (const t of data.torrents || []) {
        const name = String(t.title || '')
        const lower = name.toLowerCase()
        if (!words.slice(0, 3).every(w => lower.includes(w.slice(0, 14)))) continue
        const hash = String(t.hash || '').toLowerCase()
        if (!/^[a-f0-9]{40}$/.test(hash) || seen.has(hash)) continue
        seen.add(hash)
        out.push({
          label: ('EZTV · ' + name).slice(0, 110),
          magnet: t.magnet || `magnet:?xt=urn:btih:${hash}&dn=${encodeURIComponent(name)}`,
          page: t.episode_url || ('https://eztvx.to/search/' + encodeURIComponent(name)),
          origin: 'EZTV',
        })
      }
    } catch {}
  }
  eztvCache.set(lower0, out)
  return out
}

async function searchProvidersForTitle(title, isAnime) {
  const results = []
  const [drag, tv] = await Promise.all([
    dragSearch(title),
    eztvSearch(title),
  ])
  // Anime is a first-class channel for anime items; also fall back to Mikan
  // whenever the movie/TV channels find nothing, so manually added anime still works.
  const anime = (isAnime || (drag.length === 0 && tv.length === 0)) ? await mikanSearch(title) : []
  results.push(...anime, ...drag, ...tv)
  const byHash = new Map()
  for (const r of results) if (!byHash.has(hashOf(r.magnet))) byHash.set(hashOf(r.magnet), r)
  return Array.from(byHash.values())
}

/**
 * 系列片变体：资源站按「片名N」分页建站（如 钢铁侠3 页内含 1-3 部磁力），
 * 因此即使片名本身无序号也要补 2/3 两个编号页；不补 1（与原片名页重复）。
 */
function fuzzyVariants(title) {
  const t = String(title || '').trim()
  const base = t.replace(/[\s\dⅠⅡⅢIVX1-9]+$/gi, '').trim()
  const out = [t]
  if (base && base !== t) out.push(base)
  for (const n of ['2', '3']) {
    const v = t + n
    if (!out.includes(v)) out.push(v)
  }
  return out.slice(0, 4)
}

function scoreResult(row, year) {
  let s = 0
  const label = String(row.label || '')
  if (year && label.includes(String(year))) s += 30
  if (/bluray|bdrip|remux|web-dl|webrip|2160p|1080p|720p|x264|x265|hevc|rarbg|sparks/i.test(label)) s += 20
  if (/蜜柑计划/i.test(label)) s += 5
  if (/\[1-12\]|TV全集/i.test(label)) s -= 40
  return s
}

/** Direct HTTP media links via Bing HTML (no API key). Motrix downloads http/ftp natively. */
async function directSearch(title, year) {
  const out = []
  const seen = new Set()
  const mediaRe = /https?:\/\/[^"'<>\\\s]+?\.(?:mp4|mkv|avi|ts|m3u8)(?:\?[^"'<>\\\s]*)?/gi
  const queries = [`${title} ${year} mp4 直链`.trim(), `${title} site:archive.org`]
  for (const q of queries) {
    try {
      const { text } = await fetchText('https://www.bing.com/search?q=' + encodeURIComponent(q) + '&count=15', 7000)
      for (const m of text.matchAll(mediaRe)) {
        const u = decodeXml(m[0]).replace(/&amp;/g, '&')
        if (!seen.has(u)) { seen.add(u); out.push({ label: 'HTTP 直链 · ' + decodeURIComponent(u).slice(-64), url: u, origin: 'HTTP 直链' }) }
      }
      const links = [...text.matchAll(/<h2[^>]*>\s*<a[^>]*href="(https?:\/\/[^"]+)"/g)]
        .map(m => m[1].replace(/&amp;/g, '&'))
        .filter(u => !/bing\.com|microsoft\.com|baidu/i.test(u))
      for (const pageUrl of [...new Set(links)].slice(0, 4)) {
        try {
          const { status, url: finalUrl, text: page } = await fetchText(pageUrl, 6000)
          if (status !== 200) continue
          for (const m of page.matchAll(mediaRe)) {
            const u = decodeXml(m[0]).replace(/&amp;/g, '&')
            if (seen.has(u)) continue
            seen.add(u)
            let host = ''
            try { host = new URL(finalUrl).hostname } catch {}
            out.push({ label: 'HTTP 直链 · ' + host, url: u, page: finalUrl, origin: 'HTTP 直链' })
          }
        } catch {}
      }
    } catch {}
  }
  return out.slice(0, 12)
}

const PLAYABLE_EXT = /\.(mp4|webm|mkv|m4v|mov|ts)(?:\?|#|$)/i

/**
 * 核验直链可播放：HEAD（405/501 时降级 Range GET）确认可达，
 * Content-Type 为视频类型或扩展名可播，且支持 Range（206 或 accept-ranges: bytes，video/* 放行）。
 * 不支持浏览器原生可播（如 m3u8）的链接一律拒绝，保证「点开就能看」。
 */
async function verifyDirectUrl(url, timeoutMs = 6000) {
  try {
    let r = await fetch(url, { method: 'HEAD', headers: { 'user-agent': UA }, redirect: 'follow', signal: AbortSignal.timeout(timeoutMs) })
    if (r.status === 405 || r.status === 501) {
      r = await fetch(url, { headers: { 'user-agent': UA, range: 'bytes=0-1023' }, redirect: 'follow', signal: AbortSignal.timeout(timeoutMs) })
    }
    if (r.status !== 200 && r.status !== 206) return false
    const ct = (r.headers.get('content-type') || '').toLowerCase()
    if (ct.includes('mpegurl') || ct.includes('text/html')) return false
    const playable = ct.includes('video/') || PLAYABLE_EXT.test(url) || (ct === 'application/octet-stream' && PLAYABLE_EXT.test(url))
    if (!playable) return false
    const ranges = (r.headers.get('accept-ranges') || '').toLowerCase()
    return r.status === 206 || ranges.includes('bytes') || ct.includes('video/')
  } catch { return false }
}

function urlHost(u) { try { return new URL(u).hostname } catch { return '' } }

/**
 * 全网直链搜索（兜底）：Bing 网页抓取（含结果页探测）+ archive.org 元数据 API（均免 Key），
 * 汇总 .mp4/.webm/.mkv 等候选链接；可用性由调用方统一核验。
 */
async function wideDirectSearch({ title, year, latin, aliases = [] }) {
  const mediaRe = /https?:\/\/[^\s"'<>\\]+?\.(?:mp4|webm|mkv|m4v)(?:\?[^\s"'<>\\]*)?/gi
  const latinTerms = [latin, ...aliases.map(a => String(a))].filter(t => t && /^[\x20-\x7e]+$/.test(t)).slice(0, 2)
  const queries = [
    `${title} ${year} mp4 直链`.trim(),
    latinTerms[0] ? `${latinTerms[0]} movie mp4` : '',
    latinTerms[1] ? `${latinTerms[1]} mp4` : '',
    `${title} site:archive.org`,
  ].filter(Boolean).slice(0, 4)
  const candidates = []
  const seen = new Set()
  const push = raw => {
    const u = decodeXml(raw).replace(/&amp;/g, '&')
    if (u && !seen.has(u) && PLAYABLE_EXT.test(u)) { seen.add(u); candidates.push(u) }
  }
  // archive.org 检索 + 元数据取真实文件地址（支持 Range，核验几乎必过）。
  await Promise.all([
    (async () => {
      try {
        const q = `(${title} OR ${latinTerms[0] || title}) AND mediatype:movies`
        const { text } = await fetchText('https://archive.org/advancedsearch.php?q=' + encodeURIComponent(q) + '&fl%5B%5D=identifier&rows=5&output=json', 8000)
        const j = JSON.parse(text)
        const ids = ((j.response && j.response.docs) || []).map(d => String(d.identifier || '')).filter(Boolean).slice(0, 3)
        await Promise.all(ids.map(async id => {
          try {
            const { text: meta } = await fetchText('https://archive.org/metadata/' + encodeURIComponent(id), 8000)
            const mj = JSON.parse(meta)
            for (const f of (mj.files || [])) {
              const name = String(f.name || '')
              if (PLAYABLE_EXT.test(name) && Number(f.size || 0) > 50 * 1024 * 1024) {
                push(`https://archive.org/download/${encodeURIComponent(id)}/${name.split('/').map(encodeURIComponent).join('/')}`)
              }
            }
          } catch {}
        }))
      } catch {}
    })(),
    // Bing SERP + 结果页探测，查询词覆盖中文片名与拉丁原名/AI 别名。
    ...queries.map(async q => {
      try {
        const { text } = await fetchText('https://www.bing.com/search?q=' + encodeURIComponent(q) + '&count=15', 6000)
        for (const m of text.matchAll(mediaRe)) push(m[0])
        const links = [...text.matchAll(/<h2[^>]*>\s*<a[^>]*href="(https?:\/\/[^"]+)"/g)]
          .map(m => m[1].replace(/&amp;/g, '&'))
          .filter(u => !/bing\.com|microsoft\.com|baidu/i.test(u))
        await Promise.all([...new Set(links)].slice(0, 2).map(async pageUrl => {
          try {
            const { status, text: page } = await fetchText(pageUrl, 5000)
            if (status === 200) for (const m of page.matchAll(mediaRe)) push(m[0])
          } catch {}
        }))
      } catch {}
    }),
  ])
  return candidates.slice(0, 12).map(u => ({ label: 'HTTP 直链 · ' + urlHost(u), url: u, page: u, origin: '全网搜索' }))
}

/** B站番剧/国创公开搜索（免 Key，需 Referer）。返回 {ok, items}。 */
async function biliBangumiSearch(kw) {
  try {
    const raw = await fetchText('https://api.bilibili.com/x/web-interface/search/type?search_type=media_bangumi&keyword=' + encodeURIComponent(kw), 10000)
    const j = JSON.parse(raw.text)
    if (j.code !== 0) return { ok: false, items: [] }
    const items = []
    for (const s of (j.data && j.data.result) || []) {
      const title = decodeXml(String(s.title || '')).replace(/<[^>]+>/g, '').trim()
      const id = String(s.season_id || s.media_id || '')
      if (!id || !title) continue
      const year = (() => {
        if (s.release_date) return (String(s.release_date).match(/\d{4}/) || [''])[0]
        const n = Number(s.pubtime)
        return Number.isFinite(n) && n > 1e8 ? String(new Date(n * 1000).getFullYear()) : ''
      })()
      items.push({
        id: 'bili:' + id,
        title,
        year,
        rating: s.media_score && s.media_score.score ? s.media_score.score : '',
        cover: String(s.cover || ''),
        url: s.url || '',
        kind: s.season_type_name || 'B站番剧',
        src: 'bili',
        refId: id,
      })
    }
    return { ok: true, items }
  } catch { return { ok: false, items: [] } }
}

/**
 * JustWatch GraphQL：免 Key，覆盖电影+剧集，支持中文搜索。
 * 封面模板展开为 images.justwatch.com 的 s592 webp。
 */
const JW_GRAPHQL_URL = 'https://apis.justwatch.com/graphql'
async function justWatchSearch(kw, first = 12) {
  try {
    const query = `query($country:Country!,$language:Language!,$first:Int!,$filter:TitleFilter!){popularTitles(country:$country,language:$language,first:$first,filter:$filter,sortBy:POPULAR){edges{node{id,objectId,objectType,content(country:$country,language:$language){title,originalTitle,posterUrl,originalReleaseDate}}}}}`
    const r = await fetch(JW_GRAPHQL_URL, {
      method: 'POST',
      headers: { 'user-agent': UA, 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ query, variables: { country: 'US', language: 'zh', first, filter: { searchQuery: kw } } }),
      signal: AbortSignal.timeout(12000),
    })
    const j = await r.json()
    const items = []
    for (const edge of ((j.data && j.data.popularTitles && j.data.popularTitles.edges) || [])) {
      const node = edge.node || {}
      const content = node.content || {}
      const title = String(content.title || '').trim()
      if (!title) continue
      const poster = String(content.posterUrl || '')
      items.push({
        id: 'jw:' + (node.id || node.objectId || title),
        title,
        originalTitle: String(content.originalTitle || ''),
        year: (String(content.originalReleaseDate || '').match(/\d{4}/) || [''])[0],
        rating: '',
        cover: poster ? (poster.startsWith('http') ? poster : 'https://images.justwatch.com' + poster.replace('{profile}', 's592').replace('{format}', 'webp')) : '',
        url: '',
        kind: node.objectType === 'MOVIE' ? '电影' : node.objectType === 'SHOW' ? '剧集' : '影视',
        src: 'jw',
        refId: String(node.id || ''),
      })
    }
    return { ok: true, items }
  } catch { return { ok: false, items: [] } }
}

/** 中文片名 → 拉丁原名映射（供 EZTV 检索与链接），走 JustWatch，豆瓣已下线。
 * 返回 {latin, confident}：confident 表示片名包含或词元匹配成功，可安全用作对外链接。 */
const latinTitleCache = new Map()
async function latinTitleFor(title) {
  if (!/[\u4e00-\u9fff]/.test(title)) return { latin: title, confident: true }
  if (latinTitleCache.has(title)) return latinTitleCache.get(title)
  let latin = '', confident = false
  try {
    const jw = await justWatchSearch(title, 6)
    const latinItems = (jw.items || []).filter(it => /^[A-Za-z0-9]/.test(it.originalTitle || ''))
    const tokens = title.split(/[^A-Za-z0-9]+/).filter(t => t.length >= 3)
    const hit = latinItems.find(it =>
      it.title.includes(title) || title.includes(it.title)
      || tokens.some(w => (it.originalTitle || '').toLowerCase().includes(w.toLowerCase()))
    )
    if (hit) { latin = hit.originalTitle; confident = true }
    else if (latinItems[0]) latin = latinItems[0].originalTitle
  } catch {}
  const value = { latin, confident }
  latinTitleCache.set(title, value)
  return value
}

export function apply(ctx) {
  const latestCache = new Map()
  const searchCache = new Map()
  const pgcSearchCache = new Map()
  const SEARCH_CACHE_TTL = 15 * 60 * 1000
  const PGC_CACHE_TTL = 8 * 60 * 1000
  const LATEST_CACHE_TTL = 10 * 60 * 1000
  const LATEST_MAX_PAGES = 4
  const AI_ALIAS_BUDGET_MS = 12000
  const AI_ROUTE_TIMEOUT_MS = 6000
  const AI_ALIAS_SEARCH_MAX = 3

  function readService(name) {
    try { return typeof ctx.get === 'function' ? ctx.get(name) : undefined }
    catch { return undefined }
  }

  function debugLog(...args) {
    try { fs.appendFileSync(path.join(os.homedir(), '.dsh', 'media-library-ai-debug.log'), new Date().toISOString() + ' ' + args.map(String).join(' ') + '\n') }
    catch {}
  }

  /**
   * WorkBuddy resolves its account pool from the real DSH session. Auxiliary
   * calls from a web route have no initiating agent, so collect the live
   * session ids here and pass one as the LLM stream's sessionId.
   */
  function liveSessionIds() {
    const ids = []
    try {
      const agents = readService('agents')
      const list = agents && typeof agents.list === 'function' ? agents.list() : []
      const rows = []
      for (const a of Array.isArray(list) ? list : []) {
        let sid = ''
        try { sid = (a && a.session && a.session.id) || (a && a.sessionId) || (a && a.id) || '' } catch {}
        if (!sid) continue
        let stamp = 0
        try {
          const s = a.session
          stamp = Number((s && s.header && (s.header.updatedAt || s.header.createdAt)) || (s && s.meta && s.meta.updatedAt) || 0) || 0
        } catch {}
        rows.push({ sid, stamp })
      }
      rows.sort((a, b) => b.stamp - a.stamp)
      for (const r of rows) if (!ids.includes(r.sid)) ids.push(r.sid)
      debugLog('agents', ids.join(','))
    } catch (e) { debugLog('agents error', e.message) }
    return ids
  }

  /** AI fallback: ask the Profile model for alternate/original titles, then search real magnet sites with them. */
  async function askAiAliases(title, year, preferredModel) {
    const llm = readService('llm')
    if (!llm || typeof llm.stream !== 'function') return { aliases: [], model: '', error: 'AI 模型服务不可用' }
    const candidates = []
    const pushCandidate = c => {
      if (c && c.provider && c.model && !candidates.some(x => x.provider === c.provider && x.model === c.model)) candidates.push(c)
    }
    if (preferredModel) pushCandidate(preferredModel)
    try {
      const selection = readService('agentDefaultModel')
      const cur = selection && typeof selection.currentSelection === 'function' ? selection.currentSelection() : null
      pushCandidate(cur)
    } catch {}
    let providers = []
    try { providers = typeof llm.listProviders === 'function' ? llm.listProviders() : [] } catch {}
    for (const p of Array.isArray(providers) ? providers : []) {
      if (!p || !p.id) continue
      try {
        const models = typeof llm.listModels === 'function' ? await llm.listModels(p.id) : []
        for (const m of Array.isArray(models) ? models : []) {
          if (m && m.id) pushCandidate({ provider: p.id, model: m.id })
        }
      } catch {}
    }
    // Budget: try the session/default model first, then a few alternates; hard
    // wall-clock cap so a dead pool cannot stall the whole search for minutes.
    const startedAt = Date.now()
    let lastError = ''
    const liveIds = liveSessionIds().slice(0, 2)
    const sessionCandidates = liveIds.length ? liveIds : ['media-library-ai-fallback']
    debugLog('ai attempt', 'sessions', sessionCandidates.join(','))
    for (const route of candidates.slice(0, 4)) {
      if (Date.now() - startedAt > AI_ALIAS_BUDGET_MS) break
      for (const sessionId of sessionCandidates) {
        if (Date.now() - startedAt > AI_ALIAS_BUDGET_MS) break
        const controller = new AbortController()
        const timer = setTimeout(() => controller.abort(), AI_ROUTE_TIMEOUT_MS)
        let text = ''
        let routeError = ''
        try {
          const stream = llm.stream({
            provider: route.provider,
            model: route.model,
            system: '你是影视资源检索助手。只输出 JSON 字符串数组，不要输出任何解释。',
            messages: [{ role: 'user', content: [{ type: 'text', text: `请给出影片《${title}》${year ? '（' + year + '）' : ''} 可能使用的其他片名，用于在磁力资源站继续搜索：包括英文原名、日文原名/罗马音、港台译名、常见简称。最多 6 个，按相关性排序。只输出 JSON 字符串数组，不要编造磁力链接。` }] }],
            maxTokens: 220,
            temperature: 0.2,
            signal: controller.signal,
            sessionId,
          })
          for await (const chunk of stream) {
            if (chunk && chunk.type === 'text-delta' && typeof chunk.text === 'string') text += chunk.text
            else if (chunk && chunk.type === 'finish' && chunk.reason && chunk.reason.kind === 'error') {
              routeError = String((chunk.reason.failure && chunk.reason.failure.message) || 'AI 调用失败').slice(0, 140)
            }
          }
          clearTimeout(timer)
          if (routeError && !text) {
            lastError = routeError
            debugLog('ai route fail', route.provider + '/' + route.model, sessionId.slice(0, 8), routeError.slice(0, 80))
            continue
          }
          const m = text.match(/\[[\s\S]*\]/)
          if (!m) { debugLog('ai no json', route.provider + '/' + route.model, text.slice(0, 80)); continue }
          try {
            const arr = JSON.parse(m[0])
            if (!Array.isArray(arr)) continue
            const aliases = arr
              .filter(x => typeof x === 'string' && x.trim() && x.trim().toLowerCase() !== title.toLowerCase())
              .map(x => x.trim().slice(0, 80))
              .filter((x, i, a) => a.indexOf(x) === i)
              .slice(0, 6)
            if (aliases.length) {
              debugLog('ai ok', route.provider + '/' + route.model, sessionId.slice(0, 8), aliases.join(' | '))
              return { aliases, model: route.provider + '/' + route.model, error: '' }
            }
          } catch {}
        } catch (e) {
          clearTimeout(timer)
          lastError = String((e && e.message) || 'AI 调用失败').slice(0, 140)
        }
      }
    }
    return { aliases: [], model: '', error: lastError || '模型未返回可用别名' }
  }

  async function handler(req, res) {
    try {
      const raw = (req && req.url) || '/'
      const qIndex = raw.indexOf('?')
      const pathname = qIndex < 0 ? raw : raw.slice(0, qIndex)
      const params = new URLSearchParams(qIndex < 0 ? '' : raw.slice(qIndex + 1))
      const endpoint = pathname.replace(/^\/media-library\/api/, '').replace(/\/+$/, '') || '/'

      if (endpoint === '/ui' || endpoint === '/') {
        const html = fs.readFileSync(path.join(DIR, 'ui.html'), 'utf8')
        send(res, 200, html, 'text/html; charset=utf-8')
        return
      }
      if (endpoint === '/posters') {
        try { send(res, 200, fs.readFileSync(path.join(DIR, 'posters.json'), 'utf8'), 'application/json; charset=utf-8') }
        catch { send(res, 200, '{}', 'application/json; charset=utf-8') }
        return
      }
      if (endpoint === '/image') {
        const rawUrl = params.get('url') || ''
        let u
        try { u = new URL(rawUrl) } catch { send(res, 400, { error: 'bad_url' }); return }
        if (!/^img\d*\.doubanio\.com$/i.test(u.hostname) && !/^lain\.bgm\.tv$/i.test(u.hostname) && !/^i\d\.hdslb\.com$/i.test(u.hostname) && !/^images\.justwatch\.com$/i.test(u.hostname)) { send(res, 403, { error: 'forbidden_host' }); return }
        try {
          const r = await fetch(u.toString(), {
            headers: { 'user-agent': UA, ...(u.hostname.endsWith('doubanio.com') ? { referer: 'https://movie.douban.com/' } : {}) },
            redirect: 'follow',
            signal: AbortSignal.timeout(8000),
          })
          if (!r.ok) { send(res, 502, { error: 'upstream', status: r.status }); return }
          const buf = Buffer.from(await r.arrayBuffer())
          res.writeHead(200, { 'content-type': r.headers.get('content-type') || 'image/jpeg', 'cache-control': 'public, max-age=86400' })
          res.end(buf)
        } catch { send(res, 502, { error: 'fetch_failed' }) }
        return
      }
      if (endpoint === '/state') {
        if (req.method === 'POST') {
          const chunks = []
          for await (const c of req) chunks.push(c)
          try {
            const s = JSON.parse(Buffer.concat(chunks).toString('utf8'))
            if (s && typeof s === 'object') { writeState(s); send(res, 200, { ok: true }); return }
          } catch {}
          send(res, 400, { error: 'bad_state' })
        } else {
          send(res, 200, { state: readState() })
        }
        return
      }
      if (endpoint === '/models') {
        const llm = readService('llm')
        let selection = null
        try {
          const sel = readService('agentDefaultModel')
          const cur = sel && typeof sel.currentSelection === 'function' ? sel.currentSelection() : null
          if (cur && cur.provider && cur.model) selection = { provider: cur.provider, model: cur.model }
        } catch {}
        const providers = []
        const models = []
        if (llm && typeof llm.listProviders === 'function') {
          try {
            const list = llm.listProviders()
            for (const p of Array.isArray(list) ? list : []) {
              if (!p || !p.id) continue
              providers.push({ id: p.id, name: p.name || p.id })
              try {
                const ms = typeof llm.listModels === 'function' ? await llm.listModels(p.id) : []
                for (const m of Array.isArray(ms) ? ms : []) {
                  if (m && m.id) {
                    models.push({
                      provider: p.id,
                      id: m.id,
                      name: m.name || m.id,
                      description: m.description || '',
                      inputModalities: Array.isArray(m.inputModalities) ? m.inputModalities : [],
                      badge: m.badge ? { text: m.badge.text, tone: m.badge.tone || 'neutral' } : null,
                    })
                  }
                }
              } catch {}
            }
          } catch {}
        }
        send(res, 200, { ok: true, selection, providers, models })
        return
      }
      if (endpoint === '/search') {
        const title = (params.get('q') || '').trim()
        const year = (params.get('year') || '').trim()
        const isAnime = params.get('kind') === 'anime'
        if (!title) { send(res, 400, { error: 'empty_query' }); return }
        let preferredModel = null
        const rawModel = (params.get('model') || '').trim()
        if (rawModel.includes('::')) {
          const idx = rawModel.indexOf('::')
          const provider = rawModel.slice(0, idx).trim()
          const model = rawModel.slice(idx + 2).trim()
          if (provider && model) preferredModel = { provider, model }
        }
        // 全链路结果缓存：15 分钟内同一查询直接返回；force=1 供「重新搜源」绕过。
        const cacheKey = `${title}|${year}|${isAnime ? 1 : 0}|${preferredModel ? preferredModel.provider + '::' + preferredModel.model : ''}`
        const cacheHit = searchCache.get(cacheKey)
        if (params.get('force') !== '1' && cacheHit && Date.now() - cacheHit.at < SEARCH_CACHE_TTL) {
          send(res, 200, { ...cacheHit.body, cached: true })
          return
        }
        const variants = fuzzyVariants(title).slice(0, 4)
        const live = []
        // Providers start immediately; the AI alias call runs in parallel and
        // only ADDS extra alias searches when it resolves. No serial chain.
        const searchAlias = alias => {
          const mark = rows => rows.map(r => ({ ...r, providerResult: true, origin: (r.origin || '网络') + (alias === title ? '' : ' · 模糊匹配') }))
          if (/[\u4e00-\u9fff]/.test(alias)) return searchProvidersForTitle(alias, isAnime).then(rows => mark(rows)).catch(() => [])
          return Promise.all([isAnime ? mikanSearch(alias) : Promise.resolve([]), eztvSearch(alias)]).then(groups => mark(groups.flat())).catch(() => [])
        }
        const searchJob = (async () => {
          const groups = await Promise.all(variants.slice(0, 4).map(alias => searchAlias(alias)))
          groups.forEach(rows => live.push(...rows))
        })().catch(() => {})
        const directPromise = directSearch(fuzzyVariants(title)[0] || title, year)
        const aiPromise = askAiAliases(title, year, preferredModel)
        await Promise.all([searchJob, aiPromise])
        const aiResult = await aiPromise
        const aiAliases = aiResult.aliases || []
        const aiModel = aiResult.model || ''
        const aiError = aiResult.error || ''
        const aiUsed = aiAliases.length > 0
        // AI 别名补搜只在常规通道结果稀少时进行，避免结果充足时的额外外呼。
        if (aiAliases.length && live.length < 12) {
          const known = new Set(live.map(s => hashOf(s.magnet || s.page)))
          const aliasGroups = await Promise.all(aiAliases.slice(0, AI_ALIAS_SEARCH_MAX).map(alias => searchAlias(alias)))
          for (const rows of aliasGroups) {
            for (const r of rows) {
              if (!known.has(hashOf(r.magnet || r.page))) { known.add(hashOf(r.magnet || r.page)); live.push({ ...r, origin: (r.origin || '网络') + ' · AI别名' }) }
            }
          }
        }
        const merged = []
        const seen = new Set()
        for (const s of live) {
          if (!isAnime && /\[\d+-\d+\]|TV全集|TV版|番剧|第\d+话|\[BIG5\]|\[GB\]/i.test(String(s.label || ''))) continue
          const key = s.magnet ? hashOf(s.magnet) : s.page
          if (!key || seen.has(key)) continue
          seen.add(key)
          merged.push(s)
        }
        merged.sort((a, b) => scoreResult(b, year) - scoreResult(a, year))
        // Tracker health check: only return magnets that currently have seeders.
        const precheck = merged.slice(0, 20)
        await Promise.all(precheck.map(async s => {
          const h = s.magnet ? hashOf(s.magnet).toLowerCase() : ''
          s.health = h ? await checkHashHealth(h) : { verified: false, seeders: null, leechers: null, trackers: 0 }
        }))
        const checkedCount = precheck.filter(s => s.health && s.health.verified).length
        const alive = precheck
          .filter(s => s.health && s.health.verified && s.health.seeders > 0 && (s.health.externalPeers || 0) > 0)
          .sort((a, b) => (b.health.seeders - a.health.seeders) || ((b.health.externalPeers || 0) - (a.health.externalPeers || 0)))
        const dead = precheck.filter(s => !alive.includes(s) && s.magnet).slice(0, 12)
        const latin = await latinTitleFor(title)
        let direct = await directPromise
        // 全网直链兜底：没有有做种的磁力、或没有 HTTP 直链时，全网抓取直链候选
        // 并与 Bing 通道结果一起做可播放核验，只保留真正点得开的链接。
        if (alive.length === 0 || direct.length === 0) {
          try {
            const wide = await wideDirectSearch({ title, year, latin, aliases: aiAliases })
            const pool = [...direct, ...wide].slice(0, 14)
            const seenU = new Set()
            const verdicts = await Promise.all(pool.filter(c => { if (seenU.has(c.url)) return false; seenU.add(c.url); return true })
              .map(async c => ({ c, ok: await verifyDirectUrl(c.url) })))
            direct = verdicts.filter(v => v.ok).map(v => ({ ...v.c, verifiedPlay: true })).slice(0, 12)
          } catch {}
        }
        const sources = alive.slice(0, 60).map(s => ({
          ...s,
          seeders: s.health.seeders,
          leechers: s.health.leechers,
          healthVerified: true,
          magnet: withTrackers(s.magnet),
        }))
        for (const d of direct) sources.push({ ...d, http: true })
        let healthError = ''
        if (!sources.length && !direct.length) {
          healthError = (precheck.length
            ? (checkedCount ? 'Tracker 实测：当前结果暂无做种者，请换一个版本或稍后重试' : 'Tracker 查询超时/不可达，无法确认做种情况')
            : '') + (precheck.length ? ' · ' : '') + '未找到可观看直链，可用下方自助找种链接'
        } else if (!sources.length && direct.length) {
          healthError = '磁力暂无做种，已提供核验过的 HTTP 直链，点开即可观看或下载'
        }
        // 兜底自助找种链接：EZTV 需要拉丁原名，只在有把握匹配时给出，避免链错影片。
        const latinInfo = await latinTitleFor(title)
        const payload = {
          title,
          sources,
          deadMagnets: dead.map(s => ({ label: s.label, magnet: withTrackers(s.magnet) })),
          directCount: direct.length,
          healthChecked: precheck.length,
          healthAlive: sources.length,
          healthError,
          aiUsed,
          aiAttempted: true,
          aiAliases,
          aiModel,
          aiError: sources.length ? '' : aiError,
          searchLinks: [
            { label: '茶杯狐·在线看', url: 'https://www.cupfox.app/search?q=' + encodeURIComponent(title) },
            { label: '电影FM·在线看', url: 'https://www.dianying.fm/search/?q=' + encodeURIComponent(title) },
            { label: 'Bing', url: 'https://www.bing.com/search?q=' + encodeURIComponent(title + ' ' + year + ' 磁力链接 magnet') },
            { label: 'BT4G', url: 'https://bt4gprx.com/search?q=' + encodeURIComponent(title) },
            { label: 'BitSearch', url: 'https://bitsearch.to/search?q=' + encodeURIComponent(title) },
            ...(latinInfo.confident ? [{ label: 'EZTV（' + latinInfo.latin + '）', url: 'https://eztvx.to/search/' + encodeURIComponent(latinInfo.latin) }] : []),
            { label: 'JustWatch', url: 'https://www.justwatch.com/us/search?q=' + encodeURIComponent(title) },
          ],
        }
        searchCache.set(cacheKey, { at: Date.now(), body: payload })
        send(res, 200, payload)
        return
      }
      if (endpoint === '/mikan') {
        const q = (params.get('q') || '').trim()
        if (!q) { send(res, 400, { error: 'empty_query' }); return }
        const rows = (await mikanSearch(q)).slice(0, 14)
        await Promise.all(rows.map(async r => {
          const h = hashOf(r.magnet).toLowerCase()
          r.health = h ? await checkHashHealth(h) : { verified: false, seeders: null, leechers: null, externalPeers: 0 }
        }))
        send(res, 200, {
          ok: true,
          title: q,
          episodes: rows.map(r => ({
            label: r.label,
            magnet: withTrackers(r.magnet),
            page: r.page,
            pubTs: r.pubTs || 0,
            episode: r.episode,
            seeders: r.health.seeders,
            externalPeers: r.health.externalPeers,
            healthVerified: r.health.verified,
          })),
        })
        return
      }
      if (endpoint === '/pgc-search') {
        const kw = (params.get('q') || '').trim()
        if (!kw) { send(res, 400, { error: 'empty_query' }); return }
        const hit = pgcSearchCache.get(kw)
        if (params.get('force') !== '1' && hit && Date.now() - hit.at < PGC_CACHE_TTL) {
          send(res, 200, { ...hit.body, cached: true })
          return
        }
        // 两个数据源并行请求；任一失败都由内部兜底成空列表，不拖垮整体。
        const [bili, jw] = await Promise.all([biliBangumiSearch(kw), justWatchSearch(kw)])
        const items = [...bili.items, ...jw.items]
        const seen = new Set()
        const unique = items.filter(it => { if (seen.has(it.id)) return false; seen.add(it.id); return true })
        const srcNote = []
        if (jw.ok) srcNote.push('电影/剧集：JustWatch 公开数据（免 Key）')
        if (bili.ok) srcNote.push('番剧封面：B站公开搜索')
        const body = { ok: true, keyword: kw, items: unique, sourceNote: srcNote.join('；') || '未获取到结果' }
        pgcSearchCache.set(kw, { at: Date.now(), body })
        send(res, 200, body)
        return
      }
      if (endpoint === '/bangumi-calendar') {
        try {
          const types = [[1, 'B站番剧'], [4, 'B站国创']]
          const lists = await Promise.all(types.map(async ([st, label]) => {
            try {
              const raw = await fetchText(`https://api.bilibili.com/pgc/web/rank/list?day=7&season_type=${st}`, 12000)
              const payload = JSON.parse(raw.text)
              return ((payload.result && payload.result.list) || []).map(s => ({
                id: String((s.link || '').match(/ss(\d+)/)?.[1] || s.season_id || ''),
                title: s.title || '',
                rating: typeof s.rating === 'string' ? parseFloat(s.rating) || '' : (s.score || ''),
                cover: s.cover || '',
                url: s.link || '',
                kind: label,
                weekday: '',
                date: '',
                isNew: false,
              })).filter(x => x.id && x.title)
            } catch { return [] }
          }))
          const items = lists.flat().filter((x, i, a) => a.findIndex(y => y.id === x.id) === i)
          send(res, 200, { ok: true, kind: 'bgm', label: 'B站 番剧·国创排行', updatedAt: new Date().toISOString(), items })
        } catch (error) {
          send(res, 200, { ok: false, kind: 'bgm', items: [], error: String(error && error.message || error) })
        }
        return
      }
      if (endpoint === '/latest') {
        const kind = ['movie', 'tv', 'anime'].includes(params.get('kind')) ? params.get('kind') : 'movie'
        const force = params.get('force') === '1'
        const hit = latestCache.get(kind)
        if (force) latestCache.delete(kind)
        if (!force && hit && Date.now() - hit.at < LATEST_CACHE_TTL) {
          send(res, 200, { ...hit.payload, cached: true })
          return
        }
        const tagsFor = {
          movie: [['movie', '最新', '电影']],
          tv: [['tv', '热门', '电视剧'], ['tv', '美剧', '欧美剧'], ['tv', '日剧', '日剧'], ['tv', '韩剧', '韩剧']],
          anime: [['movie', '动画', '动画电影'], ['tv', '日本动画', '动画剧集']],
        }[kind]
        try {
          const fetchAllForTag = async (type, tag, label) => {
            const out = []
            const seen = new Set()
            let emptyStreak = 0
            for (let page = 0; page < LATEST_MAX_PAGES && emptyStreak < 2; page++) {
              const start = page * 18
              try {
                const url = `https://movie.douban.com/j/search_subjects?type=${type}&tag=${encodeURIComponent(tag)}&sort=time&page_limit=18&page_start=${start}`
                const { text } = await fetchText(url, 9000)
                const payload = JSON.parse(text)
                const rows = payload.subjects || []
                if (!rows.length) { emptyStreak++; continue }
                emptyStreak = 0
                for (const row of rows) {
                  const id = String(row.id || '')
                  if (!id || seen.has(id)) continue
                  seen.add(id)
                  out.push({
                    id,
                    title: row.title || '',
                    rating: row.rate || '',
                    cover: row.cover || '',
                    url: row.url || ('https://movie.douban.com/subject/' + id + '/'),
                    kind: label,
                    isNew: Boolean(row.is_new),
                  })
                }
              } catch { emptyStreak++ }
            }
            return out
          }
          const lists = await Promise.all(tagsFor.map(([type, tag, label]) => fetchAllForTag(type, tag, label)))
          const seen = new Set()
          const items = []
          for (const row of lists.flat()) {
            if (!row.id || seen.has(row.id)) continue
            seen.add(row.id)
            items.push(row)
          }
          const payload = {
            ok: true,
            kind,
            label: { movie: '最新电影', tv: '最新电视剧', anime: '最新动漫' }[kind],
            updatedAt: new Date().toISOString(),
            items,
          }
          latestCache.set(kind, { at: Date.now(), payload })
          send(res, 200, payload)
        } catch (error) {
          send(res, 200, { ok: false, kind, items: [], error: String(error && error.message || error) })
        }
        return
      }
      if (endpoint === '/douban') {
        const title = (params.get('q') || '').trim()
        let id = (params.get('id') || '').trim()
        const start = Math.max(0, Math.min(500, Number(params.get('start') || 0) || 0))
        if (!id && title) {
          try {
            const suggest = await fetchText('https://movie.douban.com/j/subject_suggest?q=' + encodeURIComponent(title), 7000)
            const rows = JSON.parse(suggest.text)
            const hit = (Array.isArray(rows) ? rows : []).find(r => String(r.title || '').includes(title) || title.includes(String(r.title || ''))) || rows[0]
            if (hit && hit.url) {
              const m = String(hit.url).match(/\/subject\/(\d+)/)
              if (m) id = m[1]
            }
          } catch {}
        }
        if (!id) { send(res, 200, { ok: false, reason: '未能从豆瓣匹配到该片条目', sources: [] }); return }
        let info = { id, url: 'https://movie.douban.com/subject/' + id + '/' }
        if (start === 0) {
          try {
            const detail = await fetchText(`https://m.douban.com/rexxar/api/v2/movie/${encodeURIComponent(id)}?for_mobile=1`, 8000)
            const d = JSON.parse(detail.text)
            info = {
              id,
              url: 'https://movie.douban.com/subject/' + id + '/',
              title: d.title || title,
              originalTitle: d.original_title || '',
              year: d.year || '',
              rating: d.rating && d.rating.value != null ? d.rating.value : '',
              intro: d.intro || '',
              subtitle: d.subtitle || '',
              directors: (d.directors || []).map(x => x.name).filter(Boolean),
              actors: (d.actors || []).slice(0, 6).map(x => x.name).filter(Boolean),
              collections: (d.subject_collections || []).map(x => ({ id: x.id, title: x.title })),
            }
          } catch {}
        }
        const commentUrl = 'https://movie.douban.com/subject/' + id + '/comments?status=F'
        let comments = [], sources = []
        try {
          const raw = await fetchText(`https://m.douban.com/rexxar/api/v2/movie/${encodeURIComponent(id)}/interests?count=20&start=${start}&status=F`, 8000)
          const payload = JSON.parse(raw.text)
          const seen = new Set()
          comments = (payload.interests || []).map(row => {
            const text = String(row.comment || '')
            const magnets = []
            for (const m of text.matchAll(MAGNET_RE)) {
              const key = hashOf(m[0])
              if (seen.has(key)) continue
              seen.add(key)
              magnets.push(m[0])
              sources.push({ label: '豆瓣短评磁力 · ' + (String(row.user && row.user.name) || '豆瓣用户'), magnet: m[0], page: commentUrl, origin: '豆瓣短评' })
            }
            return {
              user: (row.user && row.user.name) || '豆瓣用户',
              rating: row.rating && row.rating.value != null ? row.rating.value : '',
              text: text.slice(0, 300),
              magnets,
            }
          })
        } catch {}
        send(res, 200, { ok: true, info, comments, sources, commentUrl, start, hasMore: comments.length >= 20 })
        return
      }
      send(res, 404, { error: 'not_found' })
    } catch (error) {
      send(res, 500, { error: String(error && error.message || error) })
    }
  }

  ctx.effect(() => ctx.webServer.register({
    kind: 'prefix',
    path: '/media-library/api',
    auth: 'required',
    handler: (req, res) => { void handler(req, res) },
  }), 'media-library: host routes')
}
