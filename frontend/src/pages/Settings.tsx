import { Fragment, useEffect, useRef, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { api, User, UserIn, Integration, IntegrationInput, SslStatus, UserApiKey } from '../api/client'
import { useAuth } from '../store/auth'
import HelpButton from '../components/HelpButton'
import { copyToClipboard } from '../utils/clipboard'
import { BrandLockup } from '../components/Brand'
import UpdatePanel from '../components/UpdatePanel'

// -- Generic helpers -------------------------------------------------------------
type SettingsMap = Record<string, unknown>

function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-3 gap-4 items-start py-4 border-b border-gray-800 last:border-0">
      <div>
        <p className="text-sm font-medium text-white">{label}</p>
        {hint && <p className="text-xs text-white mt-0.5">{hint}</p>}
      </div>
      <div className="col-span-2">{children}</div>
    </div>
  )
}

function TextInput({ value, onChange, placeholder = '', secret = false, mono = false }: {
  value: string; onChange: (v: string) => void
  placeholder?: string; secret?: boolean; mono?: boolean
}) {
  return (
    <input
      type={secret ? 'password' : 'text'}
      value={value}
      onChange={e => onChange(e.target.value)}
      placeholder={placeholder}
      className={`w-full bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white placeholder-gray-600 focus:outline-hidden focus:ring-2 focus:ring-sky-500 ${mono ? 'font-mono' : ''}`}
    />
  )
}

function NumberInput({ value, onChange, min, max }: {
  value: number; onChange: (v: number) => void; min?: number; max?: number
}) {
  return (
    <input
      type="number" min={min} max={max}
      value={value}
      onChange={e => onChange(parseInt(e.target.value) || 0)}
      className="w-full bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white focus:outline-hidden focus:ring-2 focus:ring-sky-500"
    />
  )
}

function Toggle({ value, onChange }: { value: boolean; onChange: (v: boolean) => void }) {
  return (
    <button
      type="button"
      onClick={() => onChange(!value)}
      className={`relative inline-flex h-6 w-11 items-center rounded-full transition-colors ${value ? 'bg-sky-600' : 'bg-gray-700'}`}
    >
      <span className={`inline-block h-4 w-4 rounded-full bg-white transition-transform ${value ? 'translate-x-6' : 'translate-x-1'}`} />
    </button>
  )
}

function SelectInput({ value, onChange, options }: {
  value: string; onChange: (v: string) => void; options: Array<{ value: string; label: string }>
}) {
  return (
    <select
      value={value}
      onChange={e => onChange(e.target.value)}
      className="w-full bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white focus:outline-hidden focus:ring-2 focus:ring-sky-500"
    >
      {options.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
    </select>
  )
}

function SendTestButton({ channel }: { channel: string }) {
  const [status, setStatus] = useState<'idle' | 'loading' | 'sent' | 'failed' | 'skipped'>('idle')
  const [detail, setDetail] = useState('')

  const run = async () => {
    setStatus('loading')
    setDetail('')
    try {
      const res = await api.testNotification(channel)
      setStatus(res.status as 'sent' | 'failed' | 'skipped')
      setDetail(res.detail || '')
    } catch (e) {
      setStatus('failed')
      setDetail(String(e))
    }
  }

  return (
    <div className="flex items-center gap-3 mt-2 mb-1">
      <button
        onClick={run}
        disabled={status === 'loading'}
        className="px-3 py-1.5 text-xs rounded-lg border border-gray-600 bg-gray-800 hover:bg-gray-700 text-gray-300 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
      >
        {status === 'loading' ? 'Sending…' : 'Send Test'}
      </button>
      {status === 'sent'    && <span className="text-xs text-green-400">✓ Sent{detail ? ` — ${detail}` : ''}</span>}
      {status === 'skipped' && <span className="text-xs text-yellow-400">⚠ Skipped — {detail}</span>}
      {status === 'failed'  && <span className="text-xs text-red-400">✗ Failed — {detail}</span>}
    </div>
  )
}

// ── Snapshot files vary per backup, so the checkbox set is derived from
// what's actually in that snapshot ──
function SnapshotRestoreRow({ snapshot, onRestored }: {
  snapshot: { name: string; path: string; size_bytes: number; files: string[] }
  onRestored: (name: string, result: Record<string, string>) => void
}) {
  const [expanded, setExpanded] = useState(false)
  const [selected, setSelected] = useState<Set<string>>(new Set(snapshot.files))
  const [running, setRunning] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const toggle = (f: string) => {
    setSelected(prev => {
      const next = new Set(prev)
      if (next.has(f)) next.delete(f); else next.add(f)
      return next
    })
  }

  const restore = async () => {
    if (selected.size === 0) return
    const which = selected.size === snapshot.files.length ? 'all files' : Array.from(selected).join(', ')
    if (!window.confirm(`Restore ${which} from ${snapshot.name}?\n\nThis overwrites current data and cannot be undone.`)) return
    setRunning(true)
    setError(null)
    try {
      const result = await api.restoreSnapshot(snapshot.name, Array.from(selected))
      onRestored(snapshot.name, result)
      setExpanded(false)
    } catch (e: any) {
      setError(e.message || 'Restore failed')
    } finally {
      setRunning(false)
    }
  }

  return (
    <div className="text-xs text-white">
      <div className="flex items-center gap-3">
        <span className="font-mono">{snapshot.name}</span>
        <span className="text-white">{(snapshot.size_bytes / 1024 / 1024).toFixed(1)} MB</span>
        <span className="text-white">{snapshot.files.join(', ')}</span>
        <button onClick={() => setExpanded(v => !v)} className="text-blue-400 hover:text-blue-300 underline">
          {expanded ? 'Cancel' : 'Restore…'}
        </button>
      </div>
      {expanded && (
        <div className="mt-2 mb-3 ml-4 space-y-2 bg-gray-800/60 rounded-lg p-3">
          <p className="text-white">Choose which files to restore:</p>
          <div className="flex flex-wrap gap-4">
            {snapshot.files.map(f => (
              <label key={f} className="flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={selected.has(f)} onChange={() => toggle(f)} className="accent-amber-600" />
                <span className="font-mono">{f}</span>
              </label>
            ))}
          </div>
          <button onClick={restore} disabled={running || selected.size === 0}
            className="bg-amber-700 hover:bg-amber-600 disabled:opacity-50 text-white text-xs rounded-lg px-3 py-1.5 transition-colors">
            {running ? 'Restoring…' : 'Restore Selected'}
          </button>
          {error && <p className="text-red-400 mt-1">{error}</p>}
        </div>
      )}
    </div>
  )
}

function RestartServiceRow() {
  const [state, setState] = useState<'idle' | 'restarting' | 'done' | 'error'>('idle')

  const restart = async () => {
    if (state === 'restarting') return
    setState('restarting')
    try {
      await api.restartService()
      setState('done')
      setTimeout(() => setState('idle'), 8000)
    } catch {
      setState('error')
      setTimeout(() => setState('idle'), 4000)
    }
  }

  return (
    <div className="grid grid-cols-3 gap-4 items-start py-4 border-b border-gray-800">
      <div>
        <p className="text-sm font-medium text-white">Restart Service</p>
        <p className="text-xs text-white mt-0.5">Apply backend changes or recover from errors</p>
      </div>
      <div className="col-span-2 flex items-center gap-3">
        <button
          onClick={restart}
          disabled={state === 'restarting'}
          className="px-4 py-2 bg-amber-600 hover:bg-amber-500 disabled:bg-gray-700 disabled:text-white text-white text-sm font-medium rounded-lg transition-colors"
        >
          {state === 'restarting' ? 'Restarting…' : 'Restart Service'}
        </button>
        {state === 'done' && <span className="text-sm text-amber-400">Service is restarting — reload the page in ~5 seconds</span>}
        {state === 'error' && <span className="text-sm text-red-400">Restart failed — check server logs</span>}
      </div>
    </div>
  )
}

// -- Port field — lives in config.yaml, not the SQLite-backed settings; value
// is lifted to the parent so it saves through the General tab's one Save button --
function PortField({ value, onChange, loaded }: { value: number; onChange: (v: number) => void; loaded: boolean }) {
  return (
    <Field label="Port" hint="Port the app listens on. Requires a service restart — the browser will need to follow the app to the new port/URL afterward.">
      {!loaded ? (
        <p className="text-xs text-white">Loading…</p>
      ) : (
        <NumberInput value={value} onChange={onChange} min={1} max={65535} />
      )}
    </Field>
  )
}

// -- Section wrapper with Save ----------------------------------------------------
// ── Log forwarding tester ─────────────────────────────────────────────────────
// A forwarder that silently drops everything looks identical to one that works,
// so the settings page has to be able to prove the path end to end.
function LogForwardTester({ host, port, protocol }: { host: string; port: number; protocol: string }) {
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<string>('')
  const [ok, setOk] = useState<boolean | null>(null)

  const run = async () => {
    setBusy(true); setResult(''); setOk(null)
    try {
      const r = await api.logForwardTest(host, port, protocol)
      setOk(r.ok)
      setResult(r.ok
        ? `Sent 1 message to ${r.target} — check pktLog for "pktPCAP log forwarding test message"`
        : `Failed: ${r.last_error || 'no bytes sent'}`)
    } catch (e: any) {
      setOk(false); setResult(e.message || 'Test failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Field label="Test" hint="Sends one message using the values above, without saving them">
      <div className="flex items-center gap-3 flex-wrap">
        <button
          onClick={run}
          disabled={busy || !host}
          className="f-lbl f-lbl-gold border border-blue-500/40 px-4 py-2 hover:border-blue-500 hover:text-blue-200 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
        >
          {busy ? 'Sending…' : 'Send test message'}
        </button>
        {result && (
          <span className={`text-xs ${ok ? 'text-green-400' : 'text-red-400'}`}>{result}</span>
        )}
        {!host && <span className="text-xs text-gray-500">Set a collector host first</span>}
      </div>
    </Field>
  )
}

function Section({ title, help, children, onSave, saving, saved, error }: {
  title: string
  help?: { title: string; content: React.ReactNode }
  children: React.ReactNode
  onSave: () => Promise<void>
  saving: boolean
  saved: boolean
  error: string
}) {
  return (
    <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden">
      <div className="px-6 py-4 border-b border-gray-800 flex items-center gap-2">
        <h2 className="text-sm font-semibold text-white">{title}</h2>
        {help && <HelpButton title={help.title}>{help.content}</HelpButton>}
      </div>
      <div className="px-6 py-2">{children}</div>
      <div className="px-6 py-4 border-t border-gray-800 flex items-center gap-3">
        <button
          onClick={onSave}
          disabled={saving}
          className="bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white text-sm font-medium rounded-lg px-5 py-2 transition-colors"
        >
          {saving ? 'Saving…' : 'Save'}
        </button>
        {saved && <span className="text-xs text-green-400">Saved</span>}
        {error && <span className="text-xs text-red-400">{error}</span>}
      </div>
    </div>
  )
}

// ── Resonance origin ──────────────────────────────────────────────────────────
// The one string that has to be copied onto the resonance key, so it is edited
// and copied in the same place. Showing it twice — once editable in the form and
// once read-only beside a Copy button — reliably sends people to the copy.
function ResonanceOriginField({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const [detected, setDetected] = useState('')
  const [copied, setCopied] = useState(false)

  useEffect(() => { api.resonanceStatus().then(r => setDetected(r.detected_origin || '')).catch(() => {}) }, [])

  const effective = value.trim() || detected

  return (
    <div>
      <div className="flex items-center gap-2">
        <TextInput value={value} onChange={onChange} placeholder={detected || 'https://pktpcap.example.com'} mono />
        <button
          type="button"
          onClick={() => { navigator.clipboard?.writeText(effective); setCopied(true); setTimeout(() => setCopied(false), 2000) }}
          className="text-xs text-blue-400 hover:text-blue-300 whitespace-nowrap px-2"
        >{copied ? 'Copied' : 'Copy'}</button>
      </div>
      {!value.trim() && detected && (
        <p className="text-xs text-gray-500 mt-1">
          Blank — using <span className="font-mono">{detected}</span>.
        </p>
      )}
    </div>
  )
}

// ── Resonance diagnostics ─────────────────────────────────────────────────────
// Everything here answers a question an admin would otherwise have to open the
// resonance console to answer: what does this key actually allow, is this
// install's origin the one the key expects, and is the widget reaching anyone.
function ResonanceDiagnostics({ baseUrl, keyValue }: { baseUrl: string; keyValue: string }) {
  const [testing, setTesting] = useState(false)
  const [result, setResult] = useState<Awaited<ReturnType<typeof api.resonanceTest>> | null>(null)
  const [status, setStatus] = useState<Awaited<ReturnType<typeof api.resonanceStatus>> | null>(null)

  const loadStatus = () => { api.resonanceStatus().then(setStatus).catch(() => {}) }
  useEffect(loadStatus, [])

  const runTest = async () => {
    setTesting(true)
    setResult(null)
    try {
      setResult(await api.resonanceTest(baseUrl, keyValue))
    } catch (e: any) {
      setResult({ ok: false, error: e.message || 'Test failed', origin: '' })
    } finally {
      setTesting(false)
      loadStatus()
    }
  }

  const cap = (result?.cap || {}) as Record<string, unknown>
  const failures = status?.load_failures

  return (
    <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden mt-5">
      <div className="px-6 py-4 border-b border-gray-800">
        <h2 className="text-sm font-semibold text-white">Diagnostics</h2>
      </div>
      <div className="px-6 py-4 space-y-4">

        {/* getUserMedia is gated on a secure context, so the microphone cannot
            work over plain HTTP however the key is configured. */}
        {!window.isSecureContext && (
          <p className="text-xs text-amber-400">
            Served over HTTP — voice is unavailable. Text chat is unaffected.
          </p>
        )}

        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={runTest}
            disabled={testing}
            className="bg-gray-700 hover:bg-gray-600 disabled:opacity-50 text-white text-sm font-medium rounded-lg px-4 py-2 transition-colors"
          >{testing ? 'Testing…' : 'Test Connection'}</button>
          <span className="text-xs text-white">Works whether or not the widget is enabled.</span>
        </div>

        {result && !result.ok && (
          <div className="text-xs">
            <p className="text-red-400">{result.error}</p>
            {result.detail && <p className="text-gray-500 mt-0.5 font-mono">{result.detail}</p>}
          </div>
        )}

        {result?.ok && (
          <div className="text-xs text-white space-y-1">
            <p className="text-green-400">Connected — this key grants:</p>
            <p>
              ask {cap.ask ? '✓' : '✗'} &middot; mic {cap.mic ? '✓' : '✗'} &middot; speak {cap.speak ? '✓' : '✗'}
            </p>
            <p>
              Limits: {String(cap.rate_per_min ?? '?')}/min per key, {String(cap.rate_per_visitor ?? '?')}/min per person
            </p>
            <p>
              Session: {result.expires_in ? Math.round(result.expires_in / 60) : '?'} min &middot; Code: {result.code_expires_in ?? '?'}s
            </p>
            <p className="text-gray-500">Sent as {result.user_id_sent}</p>
          </div>
        )}

        {status?.breaker.open && (
          <p className="text-xs text-amber-400">
            Paused after {status.breaker.failures} failures — retrying in {status.breaker.retry_in_seconds}s.
            {status.breaker.last_error ? ` Last error: ${status.breaker.last_error}` : ''}
          </p>
        )}

        {failures && failures.events > 0 && (
          <p className="text-xs text-amber-400">
            The widget failed to load for {failures.users} user{failures.users === 1 ? '' : 's'}
            {' '}({failures.events} time{failures.events === 1 ? '' : 's'}) in the last {failures.days} days.
            Common causes are an ad blocker, a wrong server address, or resonance being unreachable.
          </p>
        )}
      </div>
    </div>
  )
}

interface SaveState { saving: boolean; saved: boolean; error: string }
const INIT: SaveState = { saving: false, saved: false, error: '' }

function useSave(keys: string[], settings: SettingsMap, onSuccess: () => void) {
  const [state, setState] = useState<SaveState>(INIT)

  const save = async () => {
    setState({ saving: true, saved: false, error: '' })
    try {
      const subset: SettingsMap = {}
      for (const k of keys) if (k in settings) subset[k] = settings[k]
      await api.updateSettings(subset)
      setState({ saving: false, saved: true, error: '' })
      onSuccess()
      setTimeout(() => setState(s => ({ ...s, saved: false })), 3000)
    } catch (e: any) {
      setState({ saving: false, saved: false, error: e.message || 'Save failed' })
    }
  }

  return { ...state, save }
}

// -- Drag-and-drop cert/key textarea ----------------------------------------------
function CertTextarea({ value, onChange, rows = 4, placeholder = 'MIIDp…', secret = false }: {
  value: string; onChange: (v: string) => void; rows?: number; placeholder?: string; secret?: boolean
}) {
  const [dragging, setDragging] = useState(false)
  const [revealed, setRevealed] = useState(false)

  const stripPem = (raw: string) =>
    raw.replace(/-----BEGIN[^-]+-----/g, '').replace(/-----END[^-]+-----/g, '').replace(/\s+/g, '')

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault()
    setDragging(false)
    const file = e.dataTransfer.files[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = () => { onChange(stripPem(reader.result as string)); setRevealed(false) }
    reader.readAsText(file)
  }

  if (secret && value && !revealed) {
    return (
      <div className="flex items-center gap-2">
        <div className="flex-1 bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm text-green-400 font-mono">
          ✓ Certificate saved
        </div>
        <button type="button" onClick={() => setRevealed(true)}
          className="text-xs text-sky-400 hover:text-sky-300 whitespace-nowrap px-2 py-1 border border-gray-700 rounded-lg bg-gray-800">Replace</button>
        <button type="button" onClick={() => onChange('')}
          className="text-xs text-red-400 hover:text-red-300 whitespace-nowrap px-2 py-1 border border-gray-700 rounded-lg bg-gray-800">Clear</button>
      </div>
    )
  }

  return (
    <div
      onDragOver={e => { e.preventDefault(); setDragging(true) }}
      onDragLeave={() => setDragging(false)}
      onDrop={handleDrop}
      className={`relative rounded-lg transition-colors ${dragging ? 'ring-2 ring-sky-400 bg-sky-950/30' : ''}`}
    >
      {secret && revealed && (
        <div className="flex justify-end mb-1">
          <button type="button" onClick={() => setRevealed(false)} className="text-xs text-gray-500 hover:text-gray-300">Cancel</button>
        </div>
      )}
      <textarea
        value={value}
        onChange={e => onChange(e.target.value)}
        rows={rows}
        placeholder={placeholder}
        className="w-full bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white placeholder-gray-600 focus:outline-hidden focus:ring-2 focus:ring-sky-500 font-mono resize-y"
      />
      {dragging && (
        <div className="absolute inset-0 flex items-center justify-center rounded-lg pointer-events-none">
          <p className="text-sky-300 text-sm font-medium bg-gray-900/80 px-3 py-1 rounded">Drop to import</p>
        </div>
      )}
      <p className="text-xs text-gray-600 mt-1">Paste content or drag &amp; drop a .pem / .crt / .cer file</p>
    </div>
  )
}

// -- SAML metadata paste box -------------------------------------------------------
function MetadataPasteBox({ onParsed }: { onParsed: (r: { entity_id: string; sso_url: string; cert: string }) => void }) {
  const [xml, setXml] = useState('')
  const [status, setStatus] = useState<'idle' | 'ok' | 'error'>('idle')
  const [msg, setMsg] = useState('')

  const handleChange = (raw: string) => {
    setXml(raw)
    if (!raw.trim()) { setStatus('idle'); setMsg(''); return }
    const result = parseIdpMetadata(raw)
    if (result.error) { setStatus('error'); setMsg(result.error) }
    else { onParsed(result); setStatus('ok'); setMsg('Entity ID, SSO URL, and certificate populated below.') }
  }

  return (
    <div className="space-y-1.5">
      <textarea
        value={xml}
        onChange={e => handleChange(e.target.value)}
        rows={5}
        placeholder={'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" …>'}
        className="w-full bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white placeholder-gray-600 focus:outline-hidden focus:ring-2 focus:ring-sky-500 font-mono resize-y"
      />
      {status === 'ok' && <p className="text-xs text-emerald-400">✓ {msg}</p>}
      {status === 'error' && <p className="text-xs text-red-400">✗ {msg}</p>}
    </div>
  )
}

function parseIdpMetadata(xml: string): { entity_id: string; sso_url: string; cert: string; error?: string } {
  try {
    const doc = new DOMParser().parseFromString(xml, 'application/xml')
    if (doc.querySelector('parsererror')) return { entity_id: '', sso_url: '', cert: '', error: 'Invalid XML — check the metadata and try again.' }

    const root = doc.querySelector('EntityDescriptor') ?? doc.documentElement
    const entity_id = root.getAttribute('entityID') ?? ''

    const ssoNodes = Array.from(doc.querySelectorAll('SingleSignOnService'))
    const redirect = ssoNodes.find(n => (n.getAttribute('Binding') ?? '').includes('HTTP-Redirect'))
    const sso_url = (redirect ?? ssoNodes[0])?.getAttribute('Location') ?? ''

    const keyDescs = Array.from(doc.querySelectorAll('KeyDescriptor'))
    const signingKd = keyDescs.find(kd => !kd.getAttribute('use') || kd.getAttribute('use') === 'signing')
    const x509El = signingKd?.querySelector('X509Certificate') ?? doc.querySelector('X509Certificate')
    const cert = x509El?.textContent?.replace(/\s+/g, '') ?? ''

    if (!entity_id && !sso_url && !cert) return { entity_id: '', sso_url: '', cert: '', error: 'No SAML IdP data found in this XML.' }
    return { entity_id, sso_url, cert }
  } catch {
    return { entity_id: '', sso_url: '', cert: '', error: 'Failed to parse XML.' }
  }
}

// -- Suite token display (inbound — pktHub calling into pktPCAP) -----------------
function SuiteTokenDisplay() {
  const [token, setToken] = useState('')
  const [revealed, setRevealed] = useState(false)
  const [copied, setCopied] = useState(false)
  const [loaded, setLoaded] = useState(false)
  const [regenerating, setRegen] = useState(false)

  const regenerate = async () => {
    if (!confirm('Generate a new token?\n\nThe current token will stop working immediately.\nYou will need to re-register this app in pktHub with the new token.')) return
    setRegen(true)
    try {
      const d = await api.regenerateSuiteToken()
      if (d.suite_token) { setToken(d.suite_token); setRevealed(true) }
    } catch {}
    setRegen(false)
  }

  useEffect(() => {
    api.getSuiteToken().then(d => { setToken(d.suite_token || ''); setLoaded(true) }).catch(() => setLoaded(true))
  }, [])

  const masked = token ? token.slice(0, 6) + '•'.repeat(28) + token.slice(-4) : ''

  return (
    <div className="grid grid-cols-3 gap-4 items-start py-3 border-b border-gray-800">
      <div>
        <p className="text-sm font-medium text-white">Suite Token</p>
        <p className="text-xs text-gray-500 mt-0.5">Copy to pktHub when registering this app</p>
      </div>
      <div className="col-span-2">
        {!loaded && <p className="text-xs text-gray-500 animate-pulse">Loading…</p>}
        {loaded && !token && <p className="text-xs text-yellow-400">No token set — visit this page again after restarting the service.</p>}
        {loaded && token && (
          <div className="flex items-center gap-2 flex-wrap">
            <code className="flex-1 min-w-0 bg-gray-900 border border-gray-700 rounded-lg px-3 py-2 text-xs font-mono text-gray-200 break-all">
              {revealed ? token : masked}
            </code>
            <button onClick={() => setRevealed(v => !v)}
              className="px-2 py-1.5 text-xs text-gray-400 hover:text-white border border-gray-700 rounded-lg bg-gray-800 whitespace-nowrap">
              {revealed ? 'Hide' : 'Reveal'}
            </button>
            <button
              onClick={async () => { const ok = await copyToClipboard(token); if (ok) { setCopied(true); setTimeout(() => setCopied(false), 2000) } }}
              className="px-3 py-1.5 text-xs font-medium text-white rounded-lg whitespace-nowrap transition-colors"
              style={{ background: copied ? '#52cc8e' : '#469fb4' }}
            >
              {copied ? '✓ Copied' : 'Copy Token'}
            </button>
            <button onClick={regenerate} disabled={regenerating} title="Generate a new token — you must re-register in pktHub after"
              className="px-2 py-1.5 text-xs font-medium text-red-400 hover:text-red-300 border border-red-800/60 hover:border-red-600 rounded-lg whitespace-nowrap disabled:opacity-40 transition-colors">
              {regenerating ? '…' : 'Regen'}
            </button>
          </div>
        )}
      </div>
    </div>
  )
}

// -- Sibling pkt app connections (outbound — pktPCAP calling into other pkt apps) --
const SIBLING_LABELS: Record<string, string> = {
  pktsnmp: 'pktSNMP — device inventory & interface metrics',
  pktflow: 'pktFlow — traffic flow context',
  pktlog: 'pktLog — syslogs',
  pktipam: 'pktIPAM — subnet/DHCP/DNS inventory',
  pktwifi: 'pktWiFi — WiFi client/AP context',
  pktsecurity: 'pktSecurity — asset/threat context',
  pktnode: 'pktNode — asset inventory',
  pkthub: 'pktHub',
}

interface IntegrationFormState {
  name: string; app_name: string; base_url: string; suite_token: string
}

const EMPTY_INTEGRATION: IntegrationFormState = { name: '', app_name: 'pktsnmp', base_url: '', suite_token: '' }

function IntegrationFormModal({ integration, onClose, onSaved }: {
  integration: Integration | null; onClose: () => void; onSaved: () => void
}) {
  const editing = !!integration
  const [form, setForm] = useState<IntegrationFormState>(
    editing ? { name: integration!.name, app_name: integration!.app_name, base_url: integration!.base_url, suite_token: '' }
            : { ...EMPTY_INTEGRATION }
  )
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const setF = <K extends keyof IntegrationFormState>(k: K, v: IntegrationFormState[K]) => setForm(f => ({ ...f, [k]: v }))

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setSaving(true)
    setError('')
    try {
      if (editing) {
        const body: Partial<IntegrationInput> = { name: form.name, base_url: form.base_url }
        if (form.suite_token) body.suite_token = form.suite_token
        await api.updateIntegration(integration!.id, body)
      } else {
        await api.createIntegration(form)
      }
      onSaved()
    } catch (e: any) {
      setError(e.message ?? 'Save failed')
    } finally {
      setSaving(false)
    }
  }

  const inp = 'w-full bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white focus:outline-hidden focus:border-sky-500'

  return (
    <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50" onClick={onClose}>
      <div className="bg-gray-900 border border-gray-700 rounded-xl w-full max-w-sm p-6" onClick={e => e.stopPropagation()}>
        <h2 className="text-lg font-semibold text-white mb-5">{editing ? `Edit — ${integration!.name}` : 'Add Connection'}</h2>
        <form onSubmit={submit} className="space-y-4">
          <div>
            <label className="text-xs text-white block mb-1">Name *</label>
            <input value={form.name} onChange={e => setF('name', e.target.value)} required autoFocus
              placeholder="e.g. Main pktsnmp" className={inp} />
          </div>
          {!editing && (
            <div>
              <label className="text-xs text-white block mb-1">App *</label>
              <select value={form.app_name} onChange={e => setF('app_name', e.target.value)} className={inp}>
                {Object.keys(SIBLING_LABELS).map(app => (
                  <option key={app} value={app}>{SIBLING_LABELS[app]}</option>
                ))}
              </select>
            </div>
          )}
          <div>
            <label className="text-xs text-white block mb-1">Base URL *</label>
            <input value={form.base_url} onChange={e => setF('base_url', e.target.value)} required
              placeholder="https://server:port" className={inp} />
          </div>
          <div>
            <label className="text-xs text-white block mb-1">Suite Token {editing ? '(leave blank to keep)' : '*'}</label>
            <input type="password" value={form.suite_token} onChange={e => setF('suite_token', e.target.value)}
              required={!editing} placeholder="From that app's Settings -> Security -> Suite Integration" className={inp} />
          </div>
          {error && <p className="text-red-400 text-xs">{error}</p>}
          <div className="flex justify-end gap-3 pt-2">
            <button type="button" onClick={onClose} className="px-4 py-2 text-sm text-white">Cancel</button>
            <button type="submit" disabled={saving} className="px-4 py-2 text-sm bg-sky-600 hover:bg-sky-500 text-white rounded-lg disabled:opacity-50">
              {saving ? 'Saving…' : (editing ? 'Save Changes' : 'Add Connection')}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}

function SiblingIntegrations() {
  const [items, setItems] = useState<Integration[]>([])
  const [loading, setLoading] = useState(true)
  const [modal, setModal] = useState<'new' | Integration | null>(null)
  const [confirm, setConfirm] = useState<Integration | null>(null)
  const [testResult, setTestResult] = useState<Record<number, string>>({})
  const [error, setError] = useState('')

  const load = () => {
    setLoading(true)
    api.getIntegrations().then(setItems).catch(e => setError(e.message)).finally(() => setLoading(false))
  }
  useEffect(load, [])

  const del = async (i: Integration) => {
    try {
      await api.deleteIntegration(i.id)
      setConfirm(null)
      load()
    } catch (e: any) {
      setError(e.message)
    }
  }

  const test = async (i: Integration) => {
    try {
      const result = await api.testIntegration(i.id)
      setTestResult(prev => ({ ...prev, [i.id]: result.healthy ? `OK — ${result.detail}` : `Failed — ${result.detail}` }))
    } catch (e: any) {
      setTestResult(prev => ({ ...prev, [i.id]: `Failed — ${e.message}` }))
    }
    load()
  }

  if (loading) return <p className="text-xs text-gray-500 animate-pulse py-3">Loading…</p>

  return (
    <div className="space-y-3 py-3">
      {error && (
        <div className="bg-red-900/30 border border-red-700/50 text-red-400 text-sm rounded-lg px-4 py-2 flex items-center justify-between">
          {error}<button onClick={() => setError('')} className="ml-4 text-red-600 hover:text-red-400">✕</button>
        </div>
      )}

      {items.map(i => (
        <div key={i.id} className="bg-gray-800/40 border border-gray-800 rounded-lg p-4">
          <div className="flex items-center justify-between mb-2">
            <div>
              <p className="text-sm font-medium text-white">{i.name}</p>
              <p className="text-xs text-gray-500">{SIBLING_LABELS[i.app_name] ?? i.app_name} · {i.base_url || 'no URL set'}</p>
            </div>
            <span className={i.health_status === 'ok' ? 'text-xs text-green-400' : 'text-xs text-gray-500'}>{i.health_status}</span>
          </div>
          <div className="flex items-center gap-3 mt-2">
            <button onClick={() => test(i)} className="text-xs text-white border border-gray-700 rounded-lg px-3 py-1.5 hover:bg-gray-800">Test Connection</button>
            <button onClick={() => setModal(i)} className="text-xs text-white hover:text-sky-400">Edit</button>
            <button onClick={() => setConfirm(i)} className="text-xs text-white hover:text-red-400">Delete</button>
            {testResult[i.id] && <span className="text-xs text-gray-400">{testResult[i.id]}</span>}
          </div>
        </div>
      ))}
      {items.length === 0 && <p className="text-sm text-gray-500 py-2">No sibling pkt app connections yet.</p>}

      <button onClick={() => setModal('new')}
        className="flex items-center gap-2 px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white text-sm rounded-lg transition-colors">
        <span className="text-base leading-none">+</span> Add Connection
      </button>

      {modal !== null && (
        <IntegrationFormModal integration={modal === 'new' ? null : modal} onClose={() => setModal(null)}
          onSaved={() => { setModal(null); load() }} />
      )}

      {confirm && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50" onClick={() => setConfirm(null)}>
          <div className="bg-gray-900 border border-gray-700 rounded-xl p-6 max-w-sm w-full" onClick={e => e.stopPropagation()}>
            <h3 className="text-white font-semibold mb-2">Delete connection?</h3>
            <p className="text-white text-sm mb-5">
              Remove <strong className="text-white">{confirm.name}</strong>? Any feature using it will stop working until reconfigured.
            </p>
            <div className="flex justify-end gap-3">
              <button onClick={() => setConfirm(null)} className="px-4 py-2 text-sm text-white">Cancel</button>
              <button onClick={() => del(confirm)} className="px-4 py-2 text-sm bg-red-600 hover:bg-red-500 text-white rounded-lg">Delete</button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

// -- User Keys tab (personal, per-user external API keys) -------------------------
// Providers whose response the user can filter down to specific sections in
// the IP Lookup modal. Keyed by provider id; each entry's field keys match
// what the backend's IPINFO_FIELDS / IPAPI_IS_FIELDS constants accept.
const FIELD_SETS: Record<string, { key: string; label: string }[]> = {
  ipinfo: [
    { key: 'geolocation', label: 'Geolocation' },
    { key: 'asn',         label: 'ASN / Org' },
    { key: 'company',     label: 'Company' },
    { key: 'privacy',     label: 'Privacy Detection (VPN/Proxy/Tor)' },
    { key: 'abuse',       label: 'Abuse Contact' },
    { key: 'domains',     label: 'Hosted Domains' },
  ],
  ipapi_is: [
    { key: 'geolocation', label: 'Geolocation' },
    { key: 'asn',         label: 'ASN / Org' },
    { key: 'company',     label: 'Company' },
    { key: 'detection',   label: 'Threat Detection (VPN/Proxy/Tor/Datacenter)' },
    { key: 'abuse',       label: 'Abuse Contact' },
  ],
  mxtoolbox: [
    { key: 'ptr',       label: 'Reverse DNS (PTR)' },
    { key: 'asn',       label: 'ASN' },
    { key: 'blacklist', label: 'Blacklist Check' },
  ],
}
const setFieldsApi: Record<string, (fields: string[]) => Promise<UserApiKey>> = {
  ipinfo: api.setIpinfoFields,
  ipapi_is: api.setIpapiIsFields,
  mxtoolbox: api.setMxtoolboxFields,
}
// The 5 providers with a section in the IP Lookup modal — AbuseIPDB and
// IPQualityScore have no per-field checkboxes (single score, not multiple
// sections) but still get the modal-section on/off toggle.
const MODAL_PROVIDERS = ['ipinfo', 'ipapi_is', 'abuseipdb', 'mxtoolbox', 'ipqualityscore']

function ApiKeysTab({ lucidToken, onLucidChange, lucidSave }: {
  lucidToken: string
  onLucidChange: (v: string) => void
  lucidSave: { saving: boolean; saved: boolean; error: string; save: () => Promise<void> }
}) {
  const { user } = useAuth()
  const [keys, setKeys]       = useState<UserApiKey[]>([])
  const [loading, setLoading] = useState(true)
  const [drafts, setDrafts]   = useState<Record<string, string>>({})
  const [saving, setSaving]   = useState<Record<string, boolean>>({})
  const [saved, setSaved]     = useState<Record<string, boolean>>({})
  const [error, setError]     = useState<Record<string, string>>({})
  const [testing, setTesting] = useState<Record<string, boolean>>({})
  const [testResult, setTestResult] = useState<Record<string, { ok: boolean; detail: string }>>({})
  const [fieldsError, setFieldsError] = useState('')

  async function handleToggleField(provider: string, fieldKey: string, checked: boolean) {
    const providerKey = keys.find(k => k.provider === provider)
    const current = providerKey?.enabled_fields ?? FIELD_SETS[provider].map(f => f.key)
    const next = checked ? [...current, fieldKey] : current.filter(f => f !== fieldKey)
    setFieldsError('')
    try {
      const updated = await setFieldsApi[provider](next)
      setKeys(prev => prev.map(k => k.provider === provider ? updated : k))
    } catch (err: any) {
      setFieldsError(err.message ?? 'Failed to save')
    }
  }

  async function handleToggleFreeTier(checked: boolean) {
    setFieldsError('')
    try {
      const updated = await api.setIpapiIsFreeTier(checked)
      setKeys(prev => prev.map(k => k.provider === 'ipapi_is' ? updated : k))
    } catch (err: any) {
      setFieldsError(err.message ?? 'Failed to save')
    }
  }

  async function handleToggleEnabled(provider: string, checked: boolean) {
    setFieldsError('')
    try {
      const updated = await api.setProviderEnabled(provider, checked)
      setKeys(prev => prev.map(k => k.provider === provider ? updated : k))
    } catch (err: any) {
      setFieldsError(err.message ?? 'Failed to save')
    }
  }

  function load() {
    setLoading(true)
    api.getUserApiKeys()
      .then(rows => { setKeys(rows); setDrafts(Object.fromEntries(rows.map(r => [r.provider, r.api_key]))) })
      .catch(() => {})
      .finally(() => setLoading(false))
  }
  useEffect(() => { load() }, [])

  async function handleSave(provider: string) {
    setSaving(s => ({ ...s, [provider]: true }))
    setError(e => ({ ...e, [provider]: '' }))
    try {
      const updated = await api.setUserApiKey(provider, drafts[provider] ?? '')
      setKeys(prev => prev.map(k => k.provider === provider ? updated : k))
      setSaved(s => ({ ...s, [provider]: true }))
      setTimeout(() => setSaved(s => ({ ...s, [provider]: false })), 2000)
    } catch (err: any) {
      setError(e => ({ ...e, [provider]: err.message ?? 'Save failed' }))
    } finally {
      setSaving(s => ({ ...s, [provider]: false }))
    }
  }

  async function handleTest(provider: string) {
    setTesting(t => ({ ...t, [provider]: true }))
    setTestResult(r => ({ ...r, [provider]: undefined as any }))
    try {
      const res = await api.testUserApiKey(provider, drafts[provider] ?? '')
      setTestResult(r => ({ ...r, [provider]: { ok: res.status === 'ok', detail: res.detail } }))
    } catch (err: any) {
      setTestResult(r => ({ ...r, [provider]: { ok: false, detail: err.message ?? 'Test failed' } }))
    } finally {
      setTesting(t => ({ ...t, [provider]: false }))
    }
  }

  const inp = 'w-full bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white placeholder-gray-600 focus:outline-hidden focus:ring-2 focus:ring-sky-500 font-mono'

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-2">
        <h2 className="text-lg font-semibold text-white">User Keys</h2>
        <HelpButton title="User Keys — How It Works">
          <p>External API keys for lookup tools (IP reputation, geolocation, etc.) are <span className="text-gray-300 font-medium">personal, not shared</span> — each user stores their own key here under their own account, and only that user's own requests use it. Nobody else, including admins, can see the key's value.</p>
          <p>Leave a field blank and save to clear a key.</p>
        </HelpButton>
      </div>
      <p className="text-sm text-white">
        Signed in as <span className="text-white font-medium">{user?.username}</span> — these keys apply to your account only.
      </p>

      {loading ? (
        <p className="text-sm text-white">Loading…</p>
      ) : (
        <div className="space-y-4 max-w-lg">
          {keys.map(k => {
            const isFreeTier = k.provider === 'ipapi_is' && k.free_tier
            return (
            <div key={k.provider} className="pb-4 border-b-2 border-gray-600 last:border-0 last:pb-0">
              <label className="block text-xs text-white mb-1">{k.label}</label>
              {MODAL_PROVIDERS.includes(k.provider) && (
                <label className="flex items-center gap-2 text-xs text-white cursor-pointer mb-1.5">
                  <input
                    type="checkbox"
                    checked={k.enabled}
                    onChange={e => handleToggleEnabled(k.provider, e.target.checked)}
                    className="accent-sky-600"
                  />
                  Show this provider in the IP Lookup modal
                </label>
              )}
              {k.provider === 'ipapi_is' && (
                <label className="flex items-center gap-2 text-xs text-white cursor-pointer mb-1.5">
                  <input
                    type="checkbox"
                    checked={k.free_tier}
                    onChange={e => handleToggleFreeTier(e.target.checked)}
                    className="accent-sky-600"
                  />
                  Use free tier (no key required, ~1,000 lookups/day)
                </label>
              )}
              <div className="flex items-center gap-2">
                <input
                  type="password"
                  value={drafts[k.provider] ?? ''}
                  onChange={e => setDrafts(d => ({ ...d, [k.provider]: e.target.value }))}
                  placeholder="Not set"
                  disabled={isFreeTier}
                  className={`${inp} ${isFreeTier ? 'opacity-40 cursor-not-allowed' : ''}`}
                />
                <button
                  onClick={() => handleTest(k.provider)}
                  disabled={isFreeTier || testing[k.provider] || !(drafts[k.provider] ?? '').trim()}
                  className="shrink-0 bg-gray-800 hover:bg-gray-700 border border-gray-700 text-white text-sm font-medium rounded-lg px-4 py-2 transition-colors disabled:opacity-50"
                >
                  {testing[k.provider] ? 'Testing…' : 'Test'}
                </button>
                <button
                  onClick={() => handleSave(k.provider)}
                  disabled={isFreeTier || saving[k.provider]}
                  className="shrink-0 bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white text-sm font-medium rounded-lg px-4 py-2 transition-colors"
                >
                  {saving[k.provider] ? 'Saving…' : 'Save'}
                </button>
              </div>
              {saved[k.provider] && <p className="text-xs text-green-400 mt-1">Saved</p>}
              {error[k.provider] && <p className="text-xs text-red-400 mt-1">{error[k.provider]}</p>}
              {testResult[k.provider] && (
                <p className={`text-xs mt-1 ${testResult[k.provider].ok ? 'text-green-400' : 'text-red-400'}`}>
                  {testResult[k.provider].ok ? '✓ ' : '✗ '}{testResult[k.provider].detail}
                </p>
              )}
              {FIELD_SETS[k.provider] && (
                <div className="mt-3 pl-1">
                  <p className="text-xs text-gray-500 mb-1.5">Shown in the IP Lookup modal:</p>
                  <div className="grid grid-cols-2 gap-x-4 gap-y-1.5">
                    {FIELD_SETS[k.provider].map(f => (
                      <label key={f.key} className="flex items-center gap-2 text-xs text-white cursor-pointer">
                        <input
                          type="checkbox"
                          checked={k.enabled_fields ? k.enabled_fields.includes(f.key) : true}
                          onChange={e => handleToggleField(k.provider, f.key, e.target.checked)}
                          className="accent-sky-600"
                        />
                        {f.label}
                      </label>
                    ))}
                  </div>
                  {fieldsError && <p className="text-xs text-red-400 mt-1">{fieldsError}</p>}
                </div>
              )}
            </div>
          )})}
        </div>
      )}

      <div className="pt-2 border-t border-gray-800 max-w-lg">
        <p className="text-xs font-semibold text-white uppercase tracking-wider mt-4 mb-1">Lucidchart</p>
        <label className="block text-xs text-white mb-1">API token</label>
        <div className="flex items-center gap-2">
          <input
            type="password"
            value={lucidToken}
            onChange={e => onLucidChange(e.target.value)}
            placeholder="eyJ…"
            className={inp}
          />
          <button
            onClick={lucidSave.save}
            disabled={lucidSave.saving}
            className="shrink-0 bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white text-sm font-medium rounded-lg px-4 py-2 transition-colors"
          >
            {lucidSave.saving ? 'Saving…' : 'Save'}
          </button>
        </div>
        {lucidSave.saved && <p className="text-xs text-green-400 mt-1">Saved</p>}
        {lucidSave.error && <p className="text-xs text-red-400 mt-1">{lucidSave.error}</p>}
        <p className="text-xs text-gray-500 mt-1">Personal Access Token from lucid.co → Account → API Tokens. Required for topology export to Lucidchart.</p>
      </div>
    </div>
  )
}

// -- Users tab ---------------------------------------------------------------------
function badge(active: boolean) {
  return active
    ? 'bg-green-900/40 text-green-400 border border-green-700/40'
    : 'bg-gray-800 text-white border border-gray-700'
}

function roleBadge(role: string) {
  const map: Record<string, string> = {
    admin:   'bg-sky-900/40 text-sky-300 border border-sky-700/40',
    viewer:  'bg-gray-800 text-white border border-gray-700',
    analyst: 'bg-purple-900/40 text-purple-300 border border-purple-700/40',
  }
  return map[role] ?? 'bg-gray-800 text-white border border-gray-700'
}

interface UserModalProps {
  user?: User | null
  onClose: () => void
  onSaved: () => void
}

function UserModal({ user, onClose, onSaved }: UserModalProps) {
  const editing = !!user
  const [form, setForm] = useState<UserIn>({
    username: user?.username ?? '',
    email:    user?.email ?? '',
    role:     user?.role ?? 'viewer',
    password: '',
  })
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)

  const set = (k: keyof UserIn, v: string) => setForm(f => ({ ...f, [k]: v }))

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!editing && !form.password) { setError('Password required for new users'); return }
    setSaving(true)
    try {
      const payload = { ...form, password: form.password || undefined }
      if (editing) await api.updateUser(user!.id, payload)
      else         await api.createUser(payload)
      onSaved()
    } catch (err: any) {
      setError(err.message ?? 'Save failed')
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50" onClick={onClose}>
      <div className="bg-gray-900 border border-gray-700 rounded-xl w-full max-w-md p-6" onClick={e => e.stopPropagation()}>
        <h2 className="text-lg font-semibold text-white mb-5">{editing ? `Edit — ${user!.username}` : 'New User'}</h2>
        <form onSubmit={submit} className="space-y-4">
          <div>
            <label className="text-xs text-white block mb-1">Username</label>
            <input value={form.username} onChange={e => set('username', e.target.value)} required
              className="w-full bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white focus:outline-hidden focus:border-sky-500" />
          </div>
          <div>
            <label className="text-xs text-white block mb-1">Email</label>
            <input type="email" value={form.email} onChange={e => set('email', e.target.value)} required
              className="w-full bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white focus:outline-hidden focus:border-sky-500" />
          </div>
          <div>
            <label className="text-xs text-white block mb-1">
              Password {editing && <span className="text-white">(leave blank to keep current)</span>}
            </label>
            <input type="password" value={form.password} onChange={e => set('password', e.target.value)}
              placeholder={editing ? '••••••••' : 'Required'}
              className="w-full bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white focus:outline-hidden focus:border-sky-500" />
          </div>
          <div>
            <label className="text-xs text-white block mb-1">Role</label>
            <select value={form.role} onChange={e => set('role', e.target.value)}
              className="w-full bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white focus:outline-hidden focus:border-sky-500">
              <option value="admin">admin</option>
              <option value="analyst">analyst</option>
              <option value="viewer">viewer</option>
            </select>
          </div>
          {error && <p className="text-red-400 text-xs">{error}</p>}
          <div className="flex justify-end gap-3 pt-2">
            <button type="button" onClick={onClose}
              className="px-4 py-2 text-sm text-white hover:text-white transition-colors">
              Cancel
            </button>
            <button type="submit" disabled={saving}
              className="px-4 py-2 text-sm bg-sky-600 hover:bg-sky-500 text-white rounded-lg transition-colors disabled:opacity-50">
              {saving ? 'Saving…' : (editing ? 'Save Changes' : 'Create User')}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}

interface ResetPwProps { user: User; onClose: () => void }

function ResetPasswordModal({ user, onClose }: ResetPwProps) {
  const [pw, setPw] = useState('')
  const [confirmPw, setConfirmPw] = useState('')
  const [saving, setSaving] = useState(false)
  const [err, setErr] = useState('')

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (pw.length < 6) { setErr('Password must be at least 6 characters'); return }
    if (pw !== confirmPw) { setErr('Passwords do not match'); return }
    setSaving(true)
    try {
      await api.resetUserPassword(user.id, pw)
      onClose()
    } catch (e: any) {
      setErr(e.message ?? 'Failed')
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50" onClick={onClose}>
      <div className="bg-gray-900 border border-gray-700 rounded-xl w-full max-w-sm p-6" onClick={e => e.stopPropagation()}>
        <h2 className="text-lg font-semibold text-white mb-1">Reset Password</h2>
        <p className="text-sm text-white mb-5">Set a new password for <span className="text-white font-medium">{user.username}</span></p>
        <form onSubmit={submit} className="space-y-4">
          <div>
            <label className="text-xs text-white block mb-1">New Password</label>
            <input type="password" value={pw} onChange={e => setPw(e.target.value)} required autoFocus
              className="w-full bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white focus:outline-hidden focus:border-sky-500" />
          </div>
          <div>
            <label className="text-xs text-white block mb-1">Confirm Password</label>
            <input type="password" value={confirmPw} onChange={e => setConfirmPw(e.target.value)} required
              className="w-full bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white focus:outline-hidden focus:border-sky-500" />
          </div>
          {err && <p className="text-red-400 text-xs">{err}</p>}
          <div className="flex justify-end gap-3 pt-2">
            <button type="button" onClick={onClose} className="px-4 py-2 text-sm text-white hover:text-white transition-colors">Cancel</button>
            <button type="submit" disabled={saving}
              className="px-4 py-2 text-sm bg-sky-600 hover:bg-sky-500 text-white rounded-lg transition-colors disabled:opacity-50">
              {saving ? 'Saving…' : 'Set Password'}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}

function UsersTab() {
  const { user: me } = useAuth()
  const [users, setUsers] = useState<User[]>([])
  const [loading, setLoading] = useState(true)
  const [modal, setModal]   = useState<'create' | User | null>(null)
  const [confirm, setConfirm] = useState<User | null>(null)
  const [resetPw, setResetPw] = useState<User | null>(null)
  const [error, setError]   = useState('')
  const [userFilter, setUserFilter]     = useState('')
  const [userSortKey, setUserSortKey]   = useState<keyof User | null>(null)
  const [userSortDir, setUserSortDir]   = useState<'asc' | 'desc'>('asc')

  const toggleUserSort = (key: keyof User) => {
    if (userSortKey === key) setUserSortDir(d => d === 'asc' ? 'desc' : 'asc')
    else { setUserSortKey(key); setUserSortDir('asc') }
  }

  const load = () => {
    setLoading(true)
    api.getUsers().then(setUsers).catch(e => setError(e.message)).finally(() => setLoading(false))
  }

  useEffect(load, [])

  const toggle = async (u: User) => {
    try {
      await api.updateUser(u.id, { is_active: !u.is_active })
      load()
    } catch (e: any) { setError(e.message) }
  }

  const del = async (u: User) => {
    try {
      await api.deleteUser(u.id)
      setConfirm(null)
      load()
    } catch (e: any) { setError(e.message) }
  }

  const unlock = async (u: User) => {
    try {
      await api.unlockUser(u.id)
      load()
    } catch (e: any) { setError(e.message) }
  }

  const makeDefaultAdmin = async (u: User) => {
    try {
      await api.setDefaultAdmin(u.id)
      load()
    } catch (e: any) { setError(e.message) }
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-2">
        <p className="text-sm font-semibold text-white">Users</p>
        <HelpButton title="Users — How It Works">
          <p>Three roles: <span className="text-gray-300 font-medium">admin</span> (full access, including this Users tab and Settings), <span className="text-gray-300 font-medium">analyst</span> (upload/analyze captures, manage feeds), and <span className="text-gray-300 font-medium">viewer</span> (read-only).</p>
          <p>This tab only manages <span className="text-gray-300 font-medium">local accounts</span> — SAML SSO users are auto-provisioned on first login.</p>
          <p><span className="text-gray-300 font-medium">Deactivate</span> blocks login immediately without deleting the account or its history — prefer it over Delete for someone who's just leaving temporarily, since Delete is permanent.</p>
          <p>After repeated failed logins an account is <span className="text-gray-300 font-medium">locked</span> for 30 minutes; if it then fails the same number of times again, it stays locked until you click the unlock icon here. The number of failures allowed is set on the Auth tab. If the only admin is locked, run <span className="text-gray-300 font-medium">scripts/unlock_user.py</span> on the server.</p>
          <p>The <span className="text-yellow-400">★</span> marks the <span className="text-gray-300 font-medium">default admin</span> — when every auth method in the Auth tab is disabled, the app skips the login page entirely and signs everyone in as this account. Click the star on any active admin to reassign it.</p>
        </HelpButton>
      </div>
      <div className="flex items-center gap-3 flex-wrap">
        <p className="text-xs text-gray-500">Local accounts only — SAML SSO users are managed in your IdP</p>
        <div className="flex items-center gap-2 ml-auto">
          <input
            value={userFilter}
            onChange={e => setUserFilter(e.target.value)}
            placeholder="Filter users…"
            className="bg-gray-800 border border-gray-700 rounded-lg px-2.5 py-1.5 text-xs text-white placeholder-gray-600 w-40 focus:outline-hidden focus:ring-1 focus:ring-sky-500"
          />
          {userFilter && <button onClick={() => setUserFilter('')} className="text-xs text-white hover:text-white">✕</button>}
          <button onClick={() => setModal('create')}
            className="flex items-center gap-2 px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white text-sm rounded-lg transition-colors">
            <span className="text-base leading-none">+</span> Add User
          </button>
        </div>
      </div>

      {error && (
        <div className="bg-red-900/30 border border-red-700/50 text-red-400 text-sm rounded-lg px-4 py-2 flex items-center justify-between">
          {error}
          <button onClick={() => setError('')} className="ml-4 text-red-600 hover:text-red-400">✕</button>
        </div>
      )}

      <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden">
        {loading ? (
          <div className="flex items-center justify-center h-32 text-white text-sm">Loading…</div>
        ) : (
          (() => {
            const USER_COLS: Array<{ label: string; key: keyof User | null; cls?: string }> = [
              { label: 'User',       key: 'username' },
              { label: 'Email',      key: 'email' },
              { label: 'Role',       key: 'role' },
              { label: 'Status',     key: 'is_active' },
              { label: 'Last Login', key: 'last_login' },
              { label: '',           key: null, cls: 'px-5 py-3' },
            ]
            const displayedUsers = users
              .filter(u => {
                if (!userFilter) return true
                const q = userFilter.toLowerCase()
                return u.username.toLowerCase().includes(q) ||
                  u.email.toLowerCase().includes(q) ||
                  u.role.toLowerCase().includes(q)
              })
              .sort((a, b) => {
                if (!userSortKey) return 0
                const av = a[userSortKey] as any
                const bv = b[userSortKey] as any
                if (typeof av === 'boolean') return userSortDir === 'asc' ? (av ? 1 : 0) - (bv ? 1 : 0) : (bv ? 1 : 0) - (av ? 1 : 0)
                if (typeof av === 'number') return userSortDir === 'asc' ? av - bv : bv - av
                return userSortDir === 'asc'
                  ? String(av ?? '').localeCompare(String(bv ?? ''))
                  : String(bv ?? '').localeCompare(String(av ?? ''))
              })
            return (
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-gray-800">
                {USER_COLS.map(col => (
                  <th
                    key={col.label}
                    onClick={() => col.key && toggleUserSort(col.key)}
                    className={`text-left px-5 py-3 text-xs font-medium uppercase tracking-wider select-none
                      ${col.key ? `cursor-pointer ${userSortKey === col.key ? 'text-sky-400' : 'text-white hover:text-gray-200'}` : (col.cls ?? 'text-white')}`}
                  >
                    {col.label}
                    {userSortKey === col.key && col.key && <span className="ml-1">{userSortDir === 'asc' ? '↑' : '↓'}</span>}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-800/60">
              {displayedUsers.map(u => (
                <tr key={u.id} className="hover:bg-gray-800/30 transition-colors">
                  <td className="px-5 py-3.5">
                    <div className="flex items-center gap-2.5">
                      <div className="w-7 h-7 rounded-full bg-sky-700/50 flex items-center justify-center text-xs font-bold text-sky-300">
                        {u.username[0].toUpperCase()}
                      </div>
                      <div>
                        <div className="flex items-center gap-1.5">
                          <p className="text-white font-medium">{u.username}</p>
                          <button
                            onClick={() => !u.is_default_admin && u.role === 'admin' && u.is_active && makeDefaultAdmin(u)}
                            disabled={u.is_default_admin || u.role !== 'admin' || !u.is_active}
                            title={u.is_default_admin
                              ? 'Default admin — auto-logged-in when all auth methods are disabled'
                              : (u.role === 'admin' && u.is_active ? 'Make default admin' : 'Only active admins can be the default admin')}
                            className={`text-sm leading-none ${u.is_default_admin ? 'text-yellow-400' : 'text-gray-500 hover:text-gray-300 disabled:hover:text-gray-500'}`}
                          >
                            {u.is_default_admin ? '★' : '☆'}
                          </button>
                        </div>
                        {u.username === me?.username && <p className="text-xs text-white">you</p>}
                      </div>
                    </div>
                  </td>
                  <td className="px-5 py-3.5 text-white">{u.email}</td>
                  <td className="px-5 py-3.5">
                    <span className={`px-2 py-0.5 rounded text-xs font-medium ${roleBadge(u.role)}`}>
                      {u.role}
                    </span>
                  </td>
                  <td className="px-5 py-3.5">
                    <span className={`px-2 py-0.5 rounded text-xs font-medium ${badge(u.is_active)}`}>
                      {u.is_active ? 'Active' : 'Disabled'}
                    </span>
                    {u.is_locked && (
                      <span className="ml-2 px-2 py-0.5 rounded text-xs font-medium bg-red-900/40 text-red-400 border border-red-700/40"
                        title={u.lock_permanent ? 'Locked until an admin unlocks it' : `Locked until ${u.locked_until} UTC`}>
                        {u.lock_permanent ? 'Locked' : 'Locked 30 min'}
                      </span>
                    )}
                  </td>
                  <td className="px-5 py-3.5 text-white text-xs">
                    {u.last_login
                      ? new Date(u.last_login.includes('T') || u.last_login.endsWith('Z') ? u.last_login : u.last_login.replace(' ', 'T') + 'Z').toLocaleString()
                      : 'Never'}
                  </td>
                  <td className="px-5 py-3.5">
                    <div className="flex items-center justify-end gap-1">
                      {u.is_locked && (
                        <button onClick={() => unlock(u)} title="Unlock account"
                          className="p-1.5 text-red-400 hover:text-green-400 hover:bg-green-900/20 rounded transition-colors">
                          <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24" strokeWidth={1.5}>
                            <path strokeLinecap="round" strokeLinejoin="round" d="M13.5 10.5V6.75a4.5 4.5 0 119 0v3.75M3.75 21.75h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H3.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z"/>
                          </svg>
                        </button>
                      )}
                      <button onClick={() => setResetPw(u)} title="Reset Password"
                        className="p-1.5 text-white hover:text-purple-400 hover:bg-purple-900/20 rounded transition-colors">
                        <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24" strokeWidth={1.5}>
                          <path strokeLinecap="round" strokeLinejoin="round" d="M15.75 5.25a3 3 0 013 3m3 0a6 6 0 01-7.029 5.912c-.563-.097-1.159.026-1.563.43L10.5 17.25H8.25v2.25H6v2.25H2.25v-2.818c0-.597.237-1.17.659-1.591l6.499-6.499c.404-.404.527-1 .43-1.563A6 6 0 1121.75 8.25z"/>
                        </svg>
                      </button>
                      <button onClick={() => setModal(u)} title="Edit"
                        className="p-1.5 text-white hover:text-sky-400 hover:bg-sky-900/20 rounded transition-colors">
                        <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24" strokeWidth={1.5}>
                          <path strokeLinecap="round" strokeLinejoin="round" d="M16.862 4.487l1.687-1.688a1.875 1.875 0 112.652 2.652L10.582 16.07a4.5 4.5 0 01-1.897 1.13L6 18l.8-2.685a4.5 4.5 0 011.13-1.897l8.932-8.931zm0 0L19.5 7.125"/>
                        </svg>
                      </button>
                      {u.username !== me?.username && (
                        <button onClick={() => toggle(u)} title={u.is_active ? 'Disable' : 'Enable'}
                          className={`p-1.5 rounded transition-colors ${
                            u.is_active
                              ? 'text-white hover:text-yellow-400 hover:bg-yellow-900/20'
                              : 'text-white hover:text-green-400 hover:bg-green-900/20'
                          }`}>
                          {u.is_active
                            ? <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24" strokeWidth={1.5}><path strokeLinecap="round" strokeLinejoin="round" d="M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636"/></svg>
                            : <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24" strokeWidth={1.5}><path strokeLinecap="round" strokeLinejoin="round" d="M9 12.75L11.25 15 15 9.75M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>
                          }
                        </button>
                      )}
                      {u.username !== me?.username && (
                        <button onClick={() => setConfirm(u)} title="Delete"
                          className="p-1.5 text-white hover:text-red-400 hover:bg-red-900/20 rounded transition-colors">
                          <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24" strokeWidth={1.5}>
                            <path strokeLinecap="round" strokeLinejoin="round" d="M14.74 9l-.346 9m-4.788 0L9.26 9m9.968-3.21c.342.052.682.107 1.022.166m-1.022-.165L18.16 19.673a2.25 2.25 0 01-2.244 2.077H8.084a2.25 2.25 0 01-2.244-2.077L4.772 5.79m14.456 0a48.108 48.108 0 00-3.478-.397m-12 .562c.34-.059.68-.114 1.022-.165m0 0a48.11 48.11 0 013.478-.397m7.5 0v-.916c0-1.18-.91-2.164-2.09-2.201a51.964 51.964 0 00-3.32 0c-1.18.037-2.09 1.022-2.09 2.201v.916m7.5 0a48.667 48.667 0 00-7.5 0"/>
                          </svg>
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
            )
          })()
        )}
      </div>

      <p className="text-xs text-white">
        Roles: <strong className="text-white">admin</strong> — full access &nbsp;·&nbsp;
        <strong className="text-white">analyst</strong> — upload/analyze, manage feeds &nbsp;·&nbsp;
        <strong className="text-white">viewer</strong> — read-only
      </p>

      {resetPw && <ResetPasswordModal user={resetPw} onClose={() => setResetPw(null)} />}

      {modal !== null && (
        <UserModal
          user={modal === 'create' ? null : modal}
          onClose={() => setModal(null)}
          onSaved={() => { setModal(null); load() }}
        />
      )}

      {confirm && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50">
          <div className="bg-gray-900 border border-gray-700 rounded-xl p-6 max-w-sm w-full">
            <h3 className="text-white font-semibold mb-2">Delete user?</h3>
            <p className="text-white text-sm mb-5">
              <strong className="text-white">{confirm.username}</strong> will be permanently removed.
              This cannot be undone.
            </p>
            <div className="flex justify-end gap-3">
              <button onClick={() => setConfirm(null)}
                className="px-4 py-2 text-sm text-white hover:text-white">Cancel</button>
              <button onClick={() => del(confirm)}
                className="px-4 py-2 text-sm bg-red-600 hover:bg-red-500 text-white rounded-lg">Delete</button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

// -- SSL certificate upload ---------------------------------------------------

function SslDropZone({ label, accept, file, onFile, dragging, onDrag }: {
  label: string; accept: string; file: File | null
  onFile: (f: File) => void; dragging: boolean; onDrag: (v: boolean) => void
}) {
  const inputRef = useRef<HTMLInputElement>(null)
  return (
    <div
      className={`flex-1 border-2 border-dashed rounded-xl p-5 flex flex-col items-center justify-center gap-2 cursor-pointer transition-colors select-none ${
        dragging    ? 'border-sky-500 bg-sky-500/10'
        : file      ? 'border-green-600 bg-green-600/10'
        : 'border-gray-700 hover:border-gray-600'
      }`}
      onClick={() => inputRef.current?.click()}
      onDragOver={e => { e.preventDefault(); onDrag(true) }}
      onDragLeave={() => onDrag(false)}
      onDrop={e => { e.preventDefault(); onDrag(false); const f = e.dataTransfer.files[0]; if (f) onFile(f) }}
    >
      <input ref={inputRef} type="file" accept={accept} className="hidden"
        onChange={e => { const f = e.target.files?.[0]; if (f) onFile(f) }} />
      {file ? (
        <>
          <svg className="w-6 h-6 text-green-400" fill="none" stroke="currentColor" viewBox="0 0 24 24" strokeWidth="2">
            <path strokeLinecap="round" strokeLinejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"/>
          </svg>
          <p className="text-xs font-medium text-green-400 text-center break-all">{file.name}</p>
          <p className="text-xs text-white">{(file.size / 1024).toFixed(1)} KB</p>
        </>
      ) : (
        <>
          <svg className="w-6 h-6 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24" strokeWidth="1.5">
            <path strokeLinecap="round" strokeLinejoin="round" d="M19.5 14.25v-2.625a3.375 3.375 0 00-3.375-3.375h-1.5A1.125 1.125 0 0113.5 7.125v-1.5a3.375 3.375 0 00-3.375-3.375H8.25m6.75 12H9m1.5-12H5.625c-.621 0-1.125.504-1.125 1.125v17.25c0 .621.504 1.125 1.125 1.125h12.75c.621 0 1.125-.504 1.125-1.125V11.25a9 9 0 00-9-9z"/>
          </svg>
          <p className="text-xs font-medium text-white text-center">{label}</p>
          <p className="text-xs text-white">Drop or click to browse</p>
        </>
      )}
    </div>
  )
}

function SslPanel() {
  const [status, setStatus]       = useState<SslStatus | null>(null)
  const [mode, setMode]           = useState<'pem' | 'pfx'>('pfx')
  const [certFile, setCertFile]   = useState<File | null>(null)
  const [keyFile,  setKeyFile]    = useState<File | null>(null)
  const [certDrag, setCertDrag]   = useState(false)
  const [keyDrag,  setKeyDrag]    = useState(false)
  const [pfxFile,  setPfxFile]    = useState<File | null>(null)
  const [pfxDrag,  setPfxDrag]    = useState(false)
  const [passphrase, setPassphrase] = useState('')
  const [uploading, setUploading] = useState(false)
  const [removing,  setRemoving]  = useState(false)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)

  useEffect(() => {
    api.getSslStatus().then(setStatus).catch(() => setStatus({ installed: false }))
  }, [])

  const uploadPem = async () => {
    if (!certFile || !keyFile) return
    setUploading(true); setMsg(null)
    try {
      const s = await api.uploadSsl(certFile, keyFile)
      setStatus(s); setCertFile(null); setKeyFile(null)
      setMsg({ ok: true, text: 'Certificate installed. Restart the service (General tab) to enable HTTPS.' })
    } catch (e: any) {
      setMsg({ ok: false, text: e.message ?? 'Upload failed' })
    } finally { setUploading(false) }
  }

  const uploadPfx = async () => {
    if (!pfxFile || !passphrase) return
    setUploading(true); setMsg(null)
    try {
      const s = await api.uploadSslPfx(pfxFile, passphrase)
      setStatus(s); setPfxFile(null); setPassphrase('')
      setMsg({ ok: true, text: 'Certificate installed from PFX. Restart the service (General tab) to enable HTTPS.' })
    } catch (e: any) {
      setMsg({ ok: false, text: e.message ?? 'Upload failed' })
    } finally { setUploading(false) }
  }

  const remove = async () => {
    setRemoving(true); setMsg(null)
    try {
      await api.deleteSsl()
      setStatus({ installed: false })
      setMsg({ ok: true, text: 'Certificate removed. Restart service to disable HTTPS.' })
    } catch (e: any) {
      setMsg({ ok: false, text: e.message ?? 'Remove failed' })
    } finally { setRemoving(false) }
  }

  const daysLeft = status?.days_until_expiry ?? 9999
  const expColor = daysLeft < 0 ? 'text-red-400' : daysLeft < 30 ? 'text-yellow-400' : 'text-green-400'
  const expBadge = daysLeft < 0 ? 'Expired' : daysLeft < 30 ? `Expires in ${daysLeft}d` : `Valid · ${daysLeft}d left`
  const pemReady = !!(certFile && keyFile)
  const pfxReady = !!(pfxFile && passphrase)

  return (
    <div className="space-y-4">
      {status?.installed ? (
        <div className="bg-gray-800 border border-gray-700 rounded-xl p-4 space-y-2">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-green-400 shrink-0"></span>
              <span className="text-sm font-medium text-white">Certificate installed</span>
            </div>
            <span className={`text-xs font-medium ${expColor}`}>{expBadge}</span>
          </div>
          {status.subject && <p className="text-xs text-white font-mono">{status.subject}</p>}
          {status.issuer  && <p className="text-xs text-white">Issued by: {status.issuer}</p>}
          {status.expires && <p className="text-xs text-white">Expires: {status.expires}</p>}
          {status.error   && <p className="text-xs text-red-400">Warning: {status.error}</p>}
          <button onClick={remove} disabled={removing} className="text-xs text-red-400 hover:text-red-300 disabled:opacity-50 pt-1">
            {removing ? 'Removing…' : '× Remove certificate'}
          </button>
        </div>
      ) : (
        <div className="flex items-center gap-2 text-sm text-white">
          <span className="w-2 h-2 rounded-full bg-gray-600 shrink-0"></span>
          No certificate installed · running HTTP
        </div>
      )}

      <div className="flex items-center gap-1 bg-gray-800 border border-gray-700 rounded-lg p-1 w-fit">
        <button onClick={() => setMode('pfx')}
          className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${mode === 'pfx' ? 'bg-sky-600 text-white' : 'text-gray-400 hover:text-white'}`}>
          PFX / P12
        </button>
        <button onClick={() => setMode('pem')}
          className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${mode === 'pem' ? 'bg-sky-600 text-white' : 'text-gray-400 hover:text-white'}`}>
          PEM (cert + key)
        </button>
      </div>

      {mode === 'pfx' ? (
        <div className="space-y-3">
          <SslDropZone label="PFX / P12 file (.pfx, .p12)" accept=".pfx,.p12"
            file={pfxFile} onFile={setPfxFile} dragging={pfxDrag} onDrag={setPfxDrag} />
          <div>
            <label className="block text-xs text-gray-400 mb-1">Passphrase</label>
            <input type="password" value={passphrase} onChange={e => setPassphrase(e.target.value)}
              placeholder="PFX passphrase"
              className="w-full bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white placeholder-gray-600 focus:outline-hidden focus:ring-2 focus:ring-sky-500" />
          </div>
          <div className="flex items-center gap-3">
            <button onClick={uploadPfx} disabled={!pfxReady || uploading}
              className="px-4 py-2 text-sm bg-sky-600 hover:bg-sky-500 text-white rounded-lg disabled:opacity-40 transition-colors">
              {uploading ? 'Uploading…' : 'Upload & Install'}
            </button>
            {!pfxReady && <span className="text-xs text-gray-500">{!pfxFile ? 'Drop a PFX file above' : 'Enter the passphrase'}</span>}
          </div>
        </div>
      ) : (
        <div className="space-y-3">
          <div className="flex gap-3">
            <SslDropZone label="Certificate (.crt / .pem)" accept=".crt,.pem,.cer"
              file={certFile} onFile={setCertFile} dragging={certDrag} onDrag={setCertDrag} />
            <SslDropZone label="Private Key (.key / .pem)" accept=".key,.pem"
              file={keyFile} onFile={setKeyFile} dragging={keyDrag} onDrag={setKeyDrag} />
          </div>
          <div className="flex items-center gap-3">
            <button onClick={uploadPem} disabled={!pemReady || uploading}
              className="px-4 py-2 text-sm bg-sky-600 hover:bg-sky-500 text-white rounded-lg disabled:opacity-40 transition-colors">
              {uploading ? 'Uploading…' : 'Upload & Install'}
            </button>
            {!pemReady && <span className="text-xs text-gray-500">Drop both cert and key files above</span>}
          </div>
        </div>
      )}

      {msg && <p className={`text-xs ${msg.ok ? 'text-green-400' : 'text-red-400'}`}>{msg.text}</p>}
      <p className="text-xs text-gray-500 bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 leading-relaxed">
        After uploading, restart the service from the <strong className="text-white">General</strong> tab.
        The service wrapper auto-detects cert files on startup — no additional config needed.
      </p>
    </div>
  )
}

// -- Capture Ingest tab (app-specific) — feed token, tshark/wireshark toggles ------
// The token is shown here deliberately (unlike the Live Feeds page in Stage 4,
// which masks it — see the "feed token visible unmasked" bug fix): this is an
// admin-only settings page, and the admin already has this value in the
// underlying /api/settings response, so hiding it here would just add friction
// without protecting anything.
function CaptureIngestTab({ settings, set, save, port }: {
  settings: SettingsMap
  set: (k: string, v: unknown) => void
  save: { saving: boolean; saved: boolean; error: string; save: () => Promise<void> }
  port: number
}) {
  const [revealed, setRevealed] = useState(false)
  const [copiedTshark, setCopiedTshark] = useState(false)
  const [copiedWs, setCopiedWs] = useState(false)

  const feedToken = (settings['feed_token'] as string) || ''
  const tsharkEnabled = (settings['tshark_capture_enabled'] as boolean) ?? true
  const wiresharkEnabled = (settings['wireshark_capture_enabled'] as boolean) ?? false
  const defaultDuration = (settings['default_capture_duration_seconds'] as number) ?? 0
  const host = window.location.hostname || 'SERVER-IP'
  const masked = feedToken ? feedToken.slice(0, 4) + '•'.repeat(20) : ''

  const generateToken = () => {
    const bytes = new Uint8Array(24)
    crypto.getRandomValues(bytes)
    const token = Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')
    set('feed_token', token)
    setRevealed(true)
  }

  const durationArg = defaultDuration > 0 ? ` -a duration:${defaultDuration}` : ''
  const tsharkCmd = `tshark -i eth0${durationArg} -w - | curl -sS -X POST \\\n  -H "Authorization: Bearer ${feedToken || 'YOUR_TOKEN'}" \\\n  -H "Content-Type: application/octet-stream" \\\n  --data-binary @- \\\n  "http://${host}:${port}/api/feed/my-capture"`

  const wsCmd = `SSH Host:  ${host}\nSSH User:  <ssh-user>\nAuth:      Key file (<your-ssh-key.pem>)\nCommand:   <install_dir>/pktpcap   (default: /opt/pktpcap/pktpcap)\nInterface: eth0`

  return (
    <Section title="Capture Ingest" onSave={save.save} saving={save.saving} saved={save.saved} error={save.error}
      help={{
        title: 'Capture Ingest — How It Works',
        content: <>
          <p>Two ways to push live packets into pktPCAP: a <span className="text-gray-300 font-medium">generic tshark/curl</span> command (works from any host with tshark installed) or <span className="text-gray-300 font-medium">Wireshark's own "SSH Remote Capture"</span> GUI feature, which runs a wrapper script on this pktPCAP host instead of dumpcap.</p>
          <p>Both push into the same <code className="text-gray-400">POST /api/feed/&#123;name&#125;</code> endpoint, authenticated with the <span className="text-gray-300 font-medium">feed token</span> below — not your login. Anyone with this token can push a capture, so treat it like a password.</p>
        </>,
      }}
    >
      <Field label="Feed token" hint="Shared secret for the tshark/curl and Wireshark-wrapper push commands below">
        <div className="flex items-center gap-2 flex-wrap">
          <code className="flex-1 min-w-0 bg-gray-900 border border-gray-700 rounded-lg px-3 py-2 text-xs font-mono text-gray-200 break-all">
            {feedToken ? (revealed ? feedToken : masked) : 'Not set'}
          </code>
          {feedToken && (
            <button onClick={() => setRevealed(v => !v)}
              className="px-2 py-1.5 text-xs text-gray-400 hover:text-white border border-gray-700 rounded-lg bg-gray-800 whitespace-nowrap">
              {revealed ? 'Hide' : 'Reveal'}
            </button>
          )}
          <button onClick={generateToken}
            className="px-3 py-1.5 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-lg whitespace-nowrap transition-colors">
            Generate New Token
          </button>
        </div>
        <p className="text-xs text-gray-500 mt-1">Generating a new token here only takes effect once you press Save below.</p>
      </Field>

      <Field label="Allow tshark / CLI captures" hint="Accept pushes from the generic tshark/curl command (any host)">
        <Toggle value={tsharkEnabled} onChange={v => set('tshark_capture_enabled', v)} />
      </Field>
      <Field label="Allow Wireshark SSH Remote Capture" hint="Accept pushes from Wireshark's SSH Remote Capture wrapper on this host">
        <Toggle value={wiresharkEnabled} onChange={v => set('wireshark_capture_enabled', v)} />
      </Field>
      <Field label="Default capture duration" hint="Auto-stops a tshark push after N seconds instead of relying on Ctrl+C, which can kill curl mid-upload and truncate the capture. 0 = no limit (manual Ctrl+C, same as before).">
        <div className="flex items-center gap-3">
          <NumberInput value={defaultDuration} onChange={v => set('default_capture_duration_seconds', v)} min={0} max={86400} />
          <span className="text-sm text-white">seconds</span>
        </div>
      </Field>

      <Field label="tshark / curl command" hint="Run this on any host with tshark installed">
        <div className="space-y-1.5">
          <pre className="bg-gray-950 border border-gray-800 rounded-lg px-3 py-2 text-xs font-mono text-emerald-400 whitespace-pre-wrap overflow-x-auto">{tsharkCmd}</pre>
          <button
            onClick={async () => { const ok = await copyToClipboard(tsharkCmd); if (ok) { setCopiedTshark(true); setTimeout(() => setCopiedTshark(false), 2000) } }}
            className="text-xs px-3 py-1.5 rounded-lg text-white transition-colors"
            style={{ background: copiedTshark ? '#52cc8e' : '#2a2418' }}
          >
            {copiedTshark ? '✓ Copied' : 'Copy Command'}
          </button>
        </div>
      </Field>

      <Field label="Wireshark SSH Remote Capture" hint="Configure a new SSH Remote Capture interface in Wireshark with these settings">
        <div className="space-y-1.5">
          <pre className="bg-gray-950 border border-gray-800 rounded-lg px-3 py-2 text-xs font-mono text-gray-300 whitespace-pre-wrap overflow-x-auto">{wsCmd}</pre>
          <button
            onClick={async () => { const ok = await copyToClipboard(wsCmd); if (ok) { setCopiedWs(true); setTimeout(() => setCopiedWs(false), 2000) } }}
            className="text-xs px-3 py-1.5 rounded-lg text-white transition-colors"
            style={{ background: copiedWs ? '#52cc8e' : '#2a2418' }}
          >
            {copiedWs ? '✓ Copied' : 'Copy Settings'}
          </button>
        </div>
      </Field>
    </Section>
  )
}

// -- Captures tab (app-specific) — storage/retention for persisted capture files ---
function CapturesTab({ settings, set, save }: {
  settings: SettingsMap
  set: (k: string, v: unknown) => void
  save: { saving: boolean; saved: boolean; error: string; save: () => Promise<void> }
}) {
  const str  = (k: string, fallback = '') => (settings[k] as string) ?? fallback
  const num  = (k: string, fallback = 0)  => (settings[k] as number) ?? fallback
  const bool = (k: string, fallback = false) => (settings[k] as boolean) ?? fallback

  return (
    <Section title="Captures" onSave={save.save} saving={save.saving} saved={save.saved} error={save.error}
      help={{
        title: 'Captures — How It Works',
        content: <>
          <p>Live feed sessions (pushed via Capture Ingest) are buffered in memory (200MB cap per session) and, once a push ends, saved to <span className="text-gray-300 font-medium">Storage path</span> below as a permanent <code className="text-gray-400">.pcapng</code> file — leave it blank and captures stay memory-only, lost on restart.</p>
          <p><span className="text-gray-300 font-medium">Quota</span> is an informational threshold shown in the Live Feeds page. <span className="text-gray-300 font-medium">Auto-purge</span>, when enabled, runs once a day and deletes capture files older than the <span className="text-gray-300 font-medium">Retention</span> window along with their entries — it is off by default, because a capture is usually evidence that cannot be re-collected.</p>
        </>,
      }}
    >
      <Field label="Storage path" hint="Directory where finished captures are saved. Blank = memory-only, not persisted.">
        <TextInput value={str('storage_path')} onChange={v => set('storage_path', v)} mono placeholder="<install_dir>/captures" />
      </Field>
      <Field label="Max upload size" hint="Largest file accepted by the Upload page">
        <div className="flex items-center gap-3">
          <NumberInput value={num('max_upload_mb', 500)} onChange={v => set('max_upload_mb', v)} min={1} max={10000} />
          <span className="text-sm text-white">MB</span>
        </div>
      </Field>
      <Field label="Storage quota" hint="Informational — shown as a usage indicator, not enforced by the backend">
        <div className="flex items-center gap-3">
          <NumberInput value={num('storage_quota_gb', 50)} onChange={v => set('storage_quota_gb', v)} min={1} max={10000} />
          <span className="text-sm text-white">GB</span>
        </div>
      </Field>
      <Field label="Retention" hint="Days to keep capture files before they're eligible for auto-purge">
        <div className="flex items-center gap-3">
          <NumberInput value={num('retention_days', 90)} onChange={v => set('retention_days', v)} min={1} max={3650} />
          <span className="text-sm text-white">days</span>
        </div>
      </Field>
      <Field label="Auto-purge" hint="Automatically delete captures past the retention window">
        <Toggle value={bool('auto_purge')} onChange={v => set('auto_purge', v)} />
      </Field>
    </Section>
  )
}

// -- Tab structure ------------------------------------------------------------------

type TabId = 'general' | 'security' | 'data' | 'notifications' | 'resonance' | 'apikeys' | 'system' | 'captures' | 'ingest'

// Tabs before gapBefore are the suite-common set every pkt app shares and make
// up the "Common" section; gapBefore and everything after it are
// pktPCAP-specific and make up the "pktPCAP" section: Captures (storage path/
// quota/retention for persisted .pcapng files) and Capture Ingest (feed
// token + tshark/Wireshark toggles + prefilled push commands).
const TABS: Array<{ id: TabId; label: string; adminOnly?: boolean; gapBefore?: boolean }> = [
  { id: 'general',       label: 'General' },
  { id: 'security',      label: 'Security' },
  { id: 'data',          label: 'Data' },
  { id: 'notifications', label: 'Notifications' },
  { id: 'resonance',     label: 'Resonance', adminOnly: true },
  { id: 'apikeys',       label: 'User Keys' },
  { id: 'system',        label: 'System' },
  { id: 'captures',      label: 'Captures', adminOnly: true, gapBefore: true },
  { id: 'ingest',        label: 'Capture Ingest', adminOnly: true },
]

// ── Top-level sections — Common holds the tabs that used to sit left of the
// divider (gapBefore); the app-specific section holds gapBefore and everything
// after it. Split point is derived from TABS itself, not duplicated here.
type SectionId = 'common' | 'app'
const APP_SECTION_LABEL = 'pktPCAP'
const FIRST_APP_TAB_INDEX = TABS.findIndex(t => t.gapBefore)
const sectionOfTab = (id: TabId): SectionId => {
  const idx = TABS.findIndex(t => t.id === id)
  return idx >= 0 && idx < FIRST_APP_TAB_INDEX ? 'common' : 'app'
}

const OSS_NOTICES: Array<{ name: string; license: string }> = [
  { name: 'FastAPI',            license: 'MIT' },
  { name: 'Uvicorn',            license: 'BSD-3-Clause' },
  { name: 'Pydantic',           license: 'MIT' },
  { name: 'pydantic-settings',  license: 'MIT' },
  { name: 'aiosqlite',          license: 'MIT' },
  { name: 'python-jose',        license: 'MIT' },
  { name: 'passlib',            license: 'BSD-2-Clause' },
  { name: 'bcrypt',             license: 'Apache-2.0' },
  { name: 'httpx',              license: 'BSD-3-Clause' },
  { name: 'python3-saml',       license: 'MIT' },
  { name: 'PyYAML',             license: 'MIT' },
  { name: 'python-dotenv',      license: 'BSD-3-Clause' },
  { name: 'aiosmtplib',         license: 'MIT' },
  { name: 'Jinja2',             license: 'BSD-3-Clause' },
  { name: 'OpenAI SDK',         license: 'Apache-2.0' },
  { name: 'python-dateutil',    license: 'BSD / Apache-2.0' },
  { name: 'python-multipart',   license: 'Apache-2.0' },
  { name: 'React',              license: 'MIT' },
  { name: 'React DOM',          license: 'MIT' },
  { name: 'React Router',       license: 'MIT' },
  { name: 'clsx',               license: 'MIT' },
  { name: 'Vite',               license: 'MIT' },
  { name: 'Tailwind CSS',       license: 'MIT' },
  { name: 'TypeScript',         license: 'Apache-2.0' },
]

// -- Security tab — its own left-hand vertical tab strip --------------------------
// All five sub-tabs apply: pktPCAP already supports SAML SSO, Suite
// Integration and SSL/TLS.
type SecurityTabId = 'users' | 'auth' | 'suite' | 'ssl'
const SECURITY_TABS: Array<{ id: SecurityTabId; label: string; adminOnly?: boolean }> = [
  { id: 'users', label: 'Users', adminOnly: true },
  { id: 'auth',  label: 'Auth' },
  { id: 'suite', label: 'Suite Integration' },
  { id: 'ssl',   label: 'SSL / TLS' },
]

// -- Data tab — its own left-hand vertical tab strip -------------------------------
type DataTabId = 'storage' | 'backups' | 'logforward'
const DATA_TABS: Array<{ id: DataTabId; label: string }> = [
  { id: 'storage', label: 'Storage' },
  { id: 'backups', label: 'Backups' },
  { id: 'logforward', label: 'Log Forwarding' },
]

export default function Settings() {
  // Settings is a desk surface — dense configuration grids and the widest
  // tables in the app. Below md it says so rather than collapsing badly,
  // but it does not lock the door: anything might matter at 2am.
  const [showOnPhone, setShowOnPhone] = useState(false)
  const { user: me } = useAuth()
  const isAdmin = me?.role === 'admin'
  // Deep-link support: /settings?tab=<id>.
  const [searchParams] = useSearchParams()
  const deepLink = ((): { tab: TabId; security?: SecurityTabId; data?: DataTabId } => {
    switch (searchParams.get('tab')) {
      case 'security': case 'data': case 'notifications': case 'apikeys':
      case 'system': case 'captures': case 'ingest':
        return { tab: searchParams.get('tab') as TabId }
      case 'integrations': return { tab: 'security', security: 'suite' }
      case 'auth':         return { tab: 'security', security: 'auth' }
      case 'users':        return { tab: 'security', security: 'users' }
      case 'backup':       return { tab: 'data', data: 'backups' }
      default:             return { tab: 'general' }
    }
  })()
  const [tab, setTab] = useState<TabId>(deepLink.tab)
  const [section, setSection] = useState<SectionId>(sectionOfTab(deepLink.tab))
  const selectSection = (s: SectionId) => {
    setSection(s)
    const firstVisible = TABS.filter(t => !t.adminOnly || isAdmin).find(t => sectionOfTab(t.id) === s)
    if (firstVisible) setTab(firstVisible.id)
  }
  const [securityTab, setSecurityTab] = useState<SecurityTabId>(deepLink.security ?? (isAdmin ? 'users' : 'auth'))
  const [dataTab, setDataTab] = useState<DataTabId>(deepLink.data ?? 'storage')
  const [settings, setSettings] = useState<SettingsMap>({})
  const [loading, setLoading] = useState(true)
  const dirtyRef = useRef(false)

  const load = async () => {
    setLoading(true)
    try { setSettings(await api.getSettings()) } finally { setLoading(false); dirtyRef.current = false }
  }
  useEffect(() => { load() }, [])

  const set = (key: string, value: unknown) => { dirtyRef.current = true; setSettings(s => ({ ...s, [key]: value })) }
  const str  = (k: string, fallback = '') => (settings[k] as string) ?? fallback
  const num  = (k: string, fallback = 0)  => (settings[k] as number) ?? fallback
  const bool = (k: string, fallback = false) => (settings[k] as boolean) ?? fallback


  // Don't show the "remotely managed" lockout when pktHub itself is the one
  // viewing this page (via the proxy embed) — only for a real direct visit.
  const hubManaged = bool('hub_settings_managed', false) && me?.authProvider !== 'suite'

  // General tab's Port field lives in config.yaml (not the SQLite settings
  // blob) so it needs its own fetch, but saves through the same one button.
  const [portValue, setPortValue]   = useState(0)
  const [portLoaded, setPortLoaded] = useState(false)
  useEffect(() => {
    api.getPort().then((r: { port: number }) => setPortValue(r.port)).catch(() => {}).finally(() => setPortLoaded(true))
  }, [])

  const [generalSaving, setGeneralSaving] = useState(false)
  const [generalSaved, setGeneralSaved]   = useState(false)
  const [generalError, setGeneralError]   = useState('')

  const saveGeneral = async () => {
    if (portValue < 1 || portValue > 65535) { setGeneralError('Enter a port between 1 and 65535'); return }
    setGeneralSaving(true); setGeneralSaved(false); setGeneralError('')
    try {
      const subset: SettingsMap = {}
      for (const k of ['app_name', 'base_url', 'timezone']) if (k in settings) subset[k] = settings[k]
      await api.updateSettings(subset)
      await api.setPort(portValue)
      await load()
      setGeneralSaved(true)
      setTimeout(() => setGeneralSaved(false), 3000)
    } catch (e: any) {
      setGeneralError(e.message || 'Save failed')
    } finally {
      setGeneralSaving(false)
    }
  }
  const authSave = useSave([
    'local_auth_enabled', 'session_timeout_minutes',
    'login_max_failed_attempts', 'address_max_failed_attempts', 'address_failure_window_minutes', 'address_block_minutes',
    'okta_saml_enabled', 'okta_saml_idp_entity_id', 'okta_saml_idp_sso_url',
    'okta_saml_idp_cert', 'okta_saml_sp_entity_id', 'okta_saml_sp_cert', 'okta_saml_sp_key',
  ], settings, load)
  const logForwardSave = useSave([
    'log_forward_enabled', 'log_forward_host', 'log_forward_port',
    'log_forward_protocol', 'log_forward_level', 'log_forward_app_name',
  ], settings, load)
  const backupSave = useSave(['auto_backup', 'backup_interval_hours', 'backup_rotation', 'backup_path', 'backup_include_captures'], settings, load)
  const lucidSave = useSave(['lucid_api_token'], settings, load)
  const capturesSave = useSave(['storage_path', 'max_upload_mb', 'storage_quota_gb', 'retention_days', 'auto_purge'], settings, load)
  const ingestSave = useSave(['feed_token', 'tshark_capture_enabled', 'wireshark_capture_enabled', 'default_capture_duration_seconds'], settings, load)
  const resonanceSave = useSave([
    'resonance_enabled', 'resonance_base_url', 'resonance_key', 'resonance_role_levels',
    'resonance_origin', 'resonance_ca_bundle',
    'resonance_style', 'resonance_target', 'resonance_label', 'resonance_side',
    'resonance_width', 'resonance_height', 'resonance_open', 'resonance_exclude_paths',
  ], settings, load)
  // Whether each role may open the assistant. The stored shape carries a third
  // "write" level for the app that also publishes a data surface; nothing here
  // reads it, so the panel offers only the two levels that do something, and
  // anything unrecognised reads as 'none' — failing closed, as the server does.
  const RESONANCE_DEFAULT_LEVELS = { admin: 'read', analyst: 'read', viewer: 'read' }
  const resonanceLevels =
    (settings['resonance_role_levels'] as Record<string, string>) ?? RESONANCE_DEFAULT_LEVELS
  const resonanceLevel = (role: string) => {
    const level = resonanceLevels[role]
    return level === 'read' || level === 'write' ? 'read' : 'none'
  }
  const setResonanceLevel = (role: string, level: string) =>
    set('resonance_role_levels', { ...resonanceLevels, [role]: level })

  const notifySave = useSave([
    'notify_slack_enabled', 'notify_slack_webhook_url', 'notify_slack_channel',
    'notify_email_enabled', 'notify_email_smtp_host', 'notify_email_smtp_port',
    'notify_email_smtp_tls', 'notify_email_username', 'notify_email_password',
    'notify_email_from', 'notify_email_default_to',
    'notify_pagerduty_enabled', 'notify_pagerduty_integration_key',
    'notify_webhook_enabled', 'notify_webhook_url',
    'notify_webhook_method', 'notify_webhook_payload_template',
    'notify_tracecat_enabled', 'notify_tracecat_webhook_url', 'notify_tracecat_api_token',
  ], settings, load)

  const [backupRunning, setBackupRunning] = useState(false)
  const [backupResult, setBackupResult] = useState<string | null>(null)
  const [backups, setBackups] = useState<Array<{ name: string; path: string; size_bytes: number; files: string[] }>>([])
  const [backupsLoaded, setBackupsLoaded] = useState(false)
  const [snapshotRestoreResult, setSnapshotRestoreResult] = useState<{ name: string; result: Record<string, string> } | null>(null)
  const ALL_BUNDLE_FILES = ['pktpcap.db', 'config.yaml']
  const [importFiles, setImportFiles] = useState<Set<string>>(new Set(ALL_BUNDLE_FILES))
  const [importFile, setImportFile] = useState<File | null>(null)
  const [importRunning, setImportRunning] = useState(false)
  const [importResult, setImportResult] = useState<Record<string, string> | null>(null)
  const [importError, setImportError] = useState<string | null>(null)
  const [exportRunning, setExportRunning] = useState(false)
  const [exportError, setExportError] = useState<string | null>(null)
  // Step-up re-auth before the bundle is generated — it carries config.yaml,
  // i.e. the key to every encrypted secret in the database, alongside it.
  const [exportPrompt, setExportPrompt] = useState(false)
  const [exportPassword, setExportPassword] = useState('')
  const [systemInfo, setSystemInfo] = useState<{
    app_name: string; version: string; install_dir: string; port: number
    github: string; license: string; developer: string; contact: string
  } | null>(null)

  useEffect(() => { api.getSystemInfo().then(setSystemInfo).catch(() => {}) }, [])

  const runBackupNow = async () => {
    setBackupRunning(true)
    setBackupResult(null)
    try {
      const r = await api.runBackupNow()
      setBackupResult(`Saved to ${r.path} — ${r.files.join(', ')}`)
      setBackups(await api.listBackups())
      setBackupsLoaded(true)
    } catch (e: any) {
      setBackupResult(`Error: ${e.message}`)
    } finally { setBackupRunning(false) }
  }
  const loadBackups = async () => {
    try { setBackups(await api.listBackups()); setBackupsLoaded(true) } catch {}
  }

  const runImport = async () => {
    if (!importFile) return
    setImportRunning(true)
    setImportResult(null)
    setImportError(null)
    try {
      const result = await api.importBundle(importFile, Array.from(importFiles))
      setImportResult(result)
    } catch (e: any) {
      setImportError(e.message || 'Import failed')
    } finally { setImportRunning(false) }
  }

  const runExport = async () => {
    setExportRunning(true)
    setExportError(null)
    try {
      const { blob, filename } = await api.exportConfig(exportPassword)
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = filename
      a.click()
      URL.revokeObjectURL(url)
      setExportPrompt(false)
      setExportPassword('')
    } catch (e: any) {
      setExportError(e.message || 'Export failed')
    } finally { setExportRunning(false) }
  }

  if (loading) {
    return <div className="flex items-center justify-center h-48 text-white"><p className="text-sm">Loading settings…</p></div>
  }

  return (
    <>
      {!showOnPhone && (
        <div className="md:hidden f-panel p-6 text-center space-y-3">
          <p className="f-lbl">Settings</p>
          <p className="text-sm text-white leading-relaxed">
            This page is built for a larger screen — dense configuration grids and
            the widest tables in the app.
          </p>
          <button onClick={() => setShowOnPhone(true)} className="f-chip f-chip-gold f-tap px-3">
            Show anyway
          </button>
        </div>
      )}

      <div className={showOnPhone ? 'space-y-4' : 'hidden md:block space-y-4'}>
      <h1 className="text-xl font-bold text-white">pktPCAP - Settings</h1>

      <div className="flex items-center gap-1 bg-gray-900 border border-gray-800 rounded-xl p-1 w-fit">
        <button onClick={() => selectSection('common')}
          className={`text-sm px-4 py-1.5 rounded-lg whitespace-nowrap transition-colors ${section === 'common' ? 'bg-gray-700 text-white' : 'text-white hover:text-white'}`}>
          Common
        </button>
        {TABS.some(t => (!t.adminOnly || isAdmin) && sectionOfTab(t.id) === 'app') && (
          <button onClick={() => selectSection('app')}
            className={`text-sm px-4 py-1.5 rounded-lg whitespace-nowrap transition-colors ${section === 'app' ? 'bg-gray-700 text-white' : 'text-white hover:text-white'}`}>
            {APP_SECTION_LABEL}
          </button>
        )}
      </div>

      <div className="flex items-center gap-1 bg-gray-900 border border-gray-800 rounded-xl p-1 w-fit overflow-x-auto">
        {TABS.filter(t => (!t.adminOnly || isAdmin) && sectionOfTab(t.id) === section).map(t => (
          <button key={t.id} onClick={() => setTab(t.id)}
            className={`text-sm px-4 py-1.5 rounded-lg whitespace-nowrap transition-colors ${tab === t.id ? 'bg-gray-700 text-white' : 'text-white hover:text-white'}`}>
            {t.label}
          </button>
        ))}
      </div>

      {hubManaged && (
        <div className="flex items-center gap-2 px-4 py-2.5 rounded-lg border border-amber-800/40 bg-amber-900/20 text-amber-300 text-sm">
          <span className="font-semibold">Remotely Managed</span>
          <span className="text-amber-300/80">— this app is registered with pktHub, which now controls Settings. Make changes from pktHub instead.</span>
        </div>
      )}

      <div className={hubManaged ? 'opacity-40 pointer-events-none select-none' : undefined}>

      {tab === 'general' && (
        <Section title="General" onSave={saveGeneral} saving={generalSaving} saved={generalSaved} error={generalError}
          help={{
            title: 'General — How It Works',
            content: <>
              <p><span className="text-gray-300 font-medium">Base URL</span> feeds the SAML ACS/metadata URLs on the Auth tab — set it to the actual externally-reachable address before configuring SSO, or those will point at the wrong place.</p>
              <p><span className="text-gray-300 font-medium">Port</span> only takes effect after a restart. Changing it moves the app to a new URL; the browser won't follow automatically.</p>
            </>,
          }}
        >
          <Field label="App name" hint="Displayed in browser tab and header">
            <TextInput value={str('app_name', 'pktPCAP')} onChange={v => set('app_name', v)} />
          </Field>
          <Field label="Timezone" hint="Affects display of timestamps in the UI">
            <SelectInput
              value={str('timezone', 'UTC')}
              onChange={v => set('timezone', v)}
              options={[
                { value: 'UTC', label: 'UTC' },
                { value: 'America/New_York', label: 'Eastern (ET)' },
                { value: 'America/Chicago', label: 'Central (CT)' },
                { value: 'America/Denver', label: 'Mountain (MT)' },
                { value: 'America/Los_Angeles', label: 'Pacific (PT)' },
              ]}
            />
          </Field>
          <PortField value={portValue} onChange={setPortValue} loaded={portLoaded} />
          <Field label="Base URL" hint="Used for SAML redirect URIs">
            <TextInput value={str('base_url')} onChange={v => set('base_url', v)} placeholder="http://SERVER-IP:8765" />
          </Field>
          <RestartServiceRow />
        </Section>
      )}

      {/* Security */}
      {tab === 'security' && (
        <div className="flex gap-4 items-start">
          <div className="flex flex-col gap-1.5 w-48 shrink-0">
            {SECURITY_TABS.filter(st => !st.adminOnly || isAdmin).map(st => (
              <button
                key={st.id}
                onClick={() => setSecurityTab(st.id)}
                className={`text-sm px-4 py-2 rounded-lg border text-left whitespace-nowrap transition-colors ${
                  securityTab === st.id
                    ? 'bg-gray-800 border-sky-500 text-white'
                    : 'bg-gray-900 border-gray-800 text-white hover:border-gray-600'
                }`}
              >
                {st.label}
              </button>
            ))}
          </div>

          <div className="flex-1 min-w-0">
            {securityTab === 'users' && isAdmin && <UsersTab />}

            {securityTab === 'auth' && (
              <Section title="Authentication" onSave={authSave.save} saving={authSave.saving} saved={authSave.saved} error={authSave.error}
                help={{
                  title: 'Authentication — How It Works',
                  content: <>
                    <p><span className="text-gray-300 font-medium">Local auth</span> and <span className="text-gray-300 font-medium">SAML SSO</span> aren't mutually exclusive — both can be on at once.</p>
                    <p>SAML users are <span className="text-gray-300 font-medium">auto-provisioned</span> on first successful login — no separate "create user" step.</p>
                    <p>Paste your IdP's metadata XML to auto-fill the fields below, then register the <span className="text-gray-300 font-medium">ACS URL</span> shown here as the Single Sign-On URL in your IdP. Both the ACS URL and SP metadata link derive from <span className="text-gray-300 font-medium">Base URL</span> on the General tab — set that correctly first.</p>
                  </>,
                }}
              >
                <Field label="Local auth" hint="Username/password login using local accounts">
                  <Toggle value={bool('local_auth_enabled', true)} onChange={v => set('local_auth_enabled', v)} />
                </Field>
                <Field label="Session timeout">
                  <div className="flex items-center gap-3">
                    <NumberInput value={num('session_timeout_minutes', 480)} onChange={v => set('session_timeout_minutes', v)} min={5} max={10080} />
                    <span className="text-sm text-white">minutes</span>
                  </div>
                </Field>
                <Field label="Failed logins before lockout" hint="Consecutive failures that lock an account: 30 minutes the first time, until an admin unlocks it the second time. Applies to local accounts">
                  <div className="flex items-center gap-3">
                    <NumberInput value={num('login_max_failed_attempts', 3)} onChange={v => set('login_max_failed_attempts', v)} min={1} max={100} />
                    <span className="text-sm text-white">attempts</span>
                  </div>
                </Field>
                <Field label="Failed sign-ins per address" hint="Failed sign-ins from one address, whatever username was tried, before that address is blocked. Behind a proxy on another host every user shares the proxy's address, so raise this there">
                  <div className="flex items-center gap-3">
                    <NumberInput value={num('address_max_failed_attempts', 10)} onChange={v => set('address_max_failed_attempts', v)} min={1} max={10000} />
                    <span className="text-sm text-white">attempts</span>
                  </div>
                </Field>
                <Field label="Counted over" hint="How long a failed sign-in counts toward the address limit. A successful sign-in does not reset it">
                  <div className="flex items-center gap-3">
                    <NumberInput value={num('address_failure_window_minutes', 15)} onChange={v => set('address_failure_window_minutes', v)} min={1} max={1440} />
                    <span className="text-sm text-white">minutes</span>
                  </div>
                </Field>
                <Field label="Address blocked for" hint="How long an address that reached the limit is refused, even with correct credentials">
                  <div className="flex items-center gap-3">
                    <NumberInput value={num('address_block_minutes', 15)} onChange={v => set('address_block_minutes', v)} min={1} max={1440} />
                    <span className="text-sm text-white">minutes</span>
                  </div>
                </Field>

                <div className="pt-4 pb-2">
                  <p className="text-xs font-semibold text-white uppercase tracking-wider">SAML 2.0 SSO</p>
                </div>
                <Field label="Enable SAML SSO">
                  <Toggle value={bool('okta_saml_enabled')} onChange={v => set('okta_saml_enabled', v)} />
                </Field>
                {bool('okta_saml_enabled') && (
                  <>
                    <Field label="Paste IdP Metadata XML" hint="Paste the full XML from your IdP's SAML app configuration. Fields below will auto-fill.">
                      <MetadataPasteBox onParsed={r => {
                        if (r.entity_id) set('okta_saml_idp_entity_id', r.entity_id)
                        if (r.sso_url) set('okta_saml_idp_sso_url', r.sso_url)
                        if (r.cert) set('okta_saml_idp_cert', r.cert)
                      }} />
                    </Field>
                    <Field label="IdP Entity ID">
                      <TextInput value={str('okta_saml_idp_entity_id')} onChange={v => set('okta_saml_idp_entity_id', v)} placeholder="https://idp.example.com/..." mono />
                    </Field>
                    <Field label="IdP SSO URL">
                      <TextInput value={str('okta_saml_idp_sso_url')} onChange={v => set('okta_saml_idp_sso_url', v)} placeholder="https://idp.example.com/sso/saml" mono />
                    </Field>
                    <Field label="IdP X.509 Certificate" hint="PEM headers are stripped automatically">
                      <CertTextarea value={str('okta_saml_idp_cert')} onChange={v => set('okta_saml_idp_cert', v)} rows={4} secret />
                    </Field>
                    <Field label="SP Entity ID" hint="Leave blank to use the auto-generated metadata URL">
                      <TextInput value={str('okta_saml_sp_entity_id')} onChange={v => set('okta_saml_sp_entity_id', v)} placeholder={`${str('base_url')}/api/auth/saml/metadata`} mono />
                    </Field>
                    <Field label="ACS URL (read-only)" hint="Register this URL as the Single Sign-On URL in your IdP">
                      <div className="flex items-center gap-2">
                        <input readOnly value={`${str('base_url')}/api/auth/saml/callback`}
                          className="flex-1 bg-gray-900 border border-gray-700 rounded-lg px-3 py-2 text-sm text-gray-400 font-mono cursor-default" />
                        <a href={`${str('base_url')}/api/auth/saml/metadata`} target="_blank" rel="noreferrer"
                          className="text-xs text-sky-400 hover:text-sky-300 whitespace-nowrap">View SP metadata ↗</a>
                      </div>
                    </Field>
                    <Field label="SP Certificate" hint="Optional: for signed authentication requests">
                      <CertTextarea value={str('okta_saml_sp_cert')} onChange={v => set('okta_saml_sp_cert', v)} rows={3} placeholder="Leave blank if not signing requests" secret />
                    </Field>
                    <Field label="SP Private Key" hint="Optional: private key for signing requests (kept secret)">
                      <CertTextarea value={str('okta_saml_sp_key')} onChange={v => set('okta_saml_sp_key', v)} rows={3} placeholder="Leave blank if not signing requests" secret />
                    </Field>
                  </>
                )}
              </Section>
            )}

            {securityTab === 'suite' && (
              <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden">
                <div className="px-6 py-4 border-b border-gray-800 flex items-center gap-2">
                  <h2 className="text-sm font-semibold text-white">Suite Integration</h2>
                  <HelpButton title="Suite Integration — How It Works">
                    <p><span className="text-gray-300 font-medium">Suite Token</span> is one-directional discovery: copy it into pktHub's App Manager when registering this app, so pktHub can proxy into it with users already signed in.</p>
                    <p><span className="text-gray-300 font-medium">Sibling pkt apps</span> below is the other direction: pktPCAP calling into other pkt apps to reuse data they've already collected. Paste each app's own suite token (from that app's Settings → Security → Suite Integration) here.</p>
                  </HelpButton>
                </div>
                <div className="px-6 py-2">
                  <SuiteTokenDisplay />
                  <div className="pt-4 pb-1">
                    <p className="text-xs font-semibold text-white uppercase tracking-wider">Sibling pkt Apps</p>
                  </div>
                  <SiblingIntegrations />
                </div>
              </div>
            )}

            {securityTab === 'ssl' && (
              <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden">
                <div className="px-6 py-4 border-b border-gray-800 flex items-center gap-2">
                  <h2 className="text-sm font-semibold text-white">SSL / TLS</h2>
                  <HelpButton title="SSL/TLS — How It Works">
                    <p>Accepts either a combined PFX/P12 file or a separate PEM cert+key pair — the running service auto-detects and loads whichever was uploaded at startup.</p>
                  </HelpButton>
                </div>
                <div className="px-6 py-4">
                  <SslPanel />
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Data */}
      {tab === 'data' && (
        <div className="flex gap-4 items-start">
          <div className="flex flex-col gap-1.5 w-48 shrink-0">
            {DATA_TABS.map(dt => (
              <button
                key={dt.id}
                onClick={() => setDataTab(dt.id)}
                className={`text-sm px-4 py-2 rounded-lg border text-left whitespace-nowrap transition-colors ${
                  dataTab === dt.id
                    ? 'bg-gray-800 border-sky-500 text-white'
                    : 'bg-gray-900 border-gray-800 text-white hover:border-gray-600'
                }`}
              >
                {dt.label}
              </button>
            ))}
          </div>

          <div className="flex-1 min-w-0">
            {dataTab === 'storage' && (
              <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden">
                <div className="px-6 py-4 border-b border-gray-800 flex items-center gap-2">
                  <h2 className="text-sm font-semibold text-white">Storage</h2>
                  <HelpButton title="Storage — How It Works">
                    <p>pktPCAP stores its own app data (settings, users, logs, capture metadata) in <span className="text-gray-300 font-medium">SQLite</span>. Capture bytes themselves live on disk at the path configured on the Captures tab, not in this database.</p>
                  </HelpButton>
                </div>
                <div className="px-6 py-2">
                  <Field label="Version">
                    <p className="text-sm text-white">{systemInfo?.version ?? '—'}</p>
                  </Field>
                  <Field label="Install directory">
                    <p className="text-sm text-white font-mono">{systemInfo?.install_dir ?? '—'}</p>
                  </Field>
                </div>
              </div>
            )}

            {dataTab === 'logforward' && (
              <Section title="Log Forwarding" onSave={logForwardSave.save} saving={logForwardSave.saving} saved={logForwardSave.saved} error={logForwardSave.error}
                help={{
                  title: 'Log Forwarding — How It Works',
                  content: <>
                    <p>Ships pktPCAP's own application log to a syslog collector — normally <span className="text-gray-300 font-medium">pktLog</span>, which listens on port <code className="text-gray-400">5514</code> — so this app's logs sit alongside the rest of the estate instead of only in its local Logs page.</p>
                    <p>Messages are sent as <span className="text-gray-300 font-medium">RFC 5424</span>. pktLog also parses RFC 3164, but 3164 timestamps carry no timezone and the collector has to guess the offset; 5424 carries a full offset so there is nothing to guess.</p>
                    <p>Delivery is fire-and-forget on a background thread — if the collector is unreachable, lines are dropped and counted rather than blocking or crashing pktPCAP. Use <span className="text-gray-300 font-medium">Send test message</span> to confirm the path end to end.</p>
                    <p><span className="text-amber-500 font-medium">pktLog drops syslog from unregistered sources.</span> This host's IP must also be present and enabled under pktLog's Settings → Collectors, or the messages are accepted on the wire and silently discarded.</p>
                    <p>Local logging is unaffected: records continue to be written to the in-app Logs page regardless of this setting.</p>
                  </>,
                }}
              >
                <Field label="Forward app logs" hint="Send this app's log records to a syslog collector (e.g. pktLog)">
                  <Toggle value={bool('log_forward_enabled')} onChange={v => set('log_forward_enabled', v)} />
                </Field>
                <Field label="Collector host" hint="Hostname or IP of the pktLog / syslog collector">
                  <TextInput value={str('log_forward_host')} onChange={v => set('log_forward_host', v)} placeholder="10.0.0.10" />
                </Field>
                <Field label="Port" hint="pktLog listens on 5514 by default">
                  <NumberInput value={num('log_forward_port', 5514)} onChange={v => set('log_forward_port', v)} min={1} max={65535} />
                </Field>
                <Field label="Protocol" hint="UDP is fire-and-forget; TCP confirms delivery to the collector">
                  <SelectInput value={str('log_forward_protocol') || 'udp'} onChange={v => set('log_forward_protocol', v)}
                          options={[{ value: 'udp', label: 'UDP' }, { value: 'tcp', label: 'TCP' }]} />
                </Field>
                <Field label="Minimum level" hint="Records below this level are not forwarded">
                  <SelectInput value={str('log_forward_level') || 'INFO'} onChange={v => set('log_forward_level', v)}
                          options={[
                            { value: 'DEBUG', label: 'Debug' }, { value: 'INFO', label: 'Info' },
                            { value: 'WARNING', label: 'Warning' }, { value: 'ERROR', label: 'Error' },
                          ]} />
                </Field>
                <Field label="Application name" hint="Appears as the APP-NAME field in the syslog message">
                  <TextInput value={str('log_forward_app_name') || 'pktpcap'} onChange={v => set('log_forward_app_name', v)} placeholder="pktpcap" />
                </Field>
                <LogForwardTester
                  host={str('log_forward_host')}
                  port={num('log_forward_port', 5514)}
                  protocol={str('log_forward_protocol') || 'udp'}
                />
              </Section>
            )}

            {dataTab === 'backups' && (
              <Section title="Backup" onSave={backupSave.save} saving={backupSave.saving} saved={backupSave.saved} error={backupSave.error}
                help={{
                  title: 'Backup — How It Works',
                  content: <>
                    <p>A backup includes the SQLite database (settings, users, capture metadata) and <code className="text-gray-400">config.yaml</code>. Enable <span className="text-gray-300 font-medium">Include captures</span> to also copy the capture files themselves — this can be large.</p>
                    <p><span className="text-gray-300 font-medium">Rotation count</span> caps how many snapshots stay on disk — the oldest is deleted automatically once you exceed it.</p>
                    <p>Snapshots above can be restored directly from the server — no download/upload round trip needed. Both that and the bundle upload let you pick which files to restore instead of always restoring everything. <span className="text-amber-500 font-medium">Restore always requires a service restart</span> afterward for config changes to apply.</p>
                  </>,
                }}
              >
                <Field label="Auto backup" hint="Run a scheduled backup on the server at the configured interval">
                  <Toggle value={bool('auto_backup')} onChange={v => set('auto_backup', v)} />
                </Field>
                <Field label="Interval" hint="Hours between automatic backup runs">
                  <div className="flex items-center gap-3">
                    <NumberInput value={num('backup_interval_hours', 24)} onChange={v => set('backup_interval_hours', v)} min={1} max={720} />
                    <span className="text-sm text-white">hours</span>
                  </div>
                </Field>
                <Field label="Rotation count" hint="Number of snapshots to keep — oldest deleted when exceeded">
                  <NumberInput value={num('backup_rotation', 7)} onChange={v => set('backup_rotation', v)} min={1} max={100} />
                </Field>
                <Field label="Backup path" hint="Directory on server where snapshots are stored">
                  <TextInput value={str('backup_path')} onChange={v => set('backup_path', v)} mono placeholder="<install_dir>/backups" />
                </Field>
                <Field label="Include captures" hint="Also copy capture files into each backup snapshot (can be large)">
                  <Toggle value={bool('backup_include_captures')} onChange={v => set('backup_include_captures', v)} />
                </Field>
                <Field label="Manual backup" hint="Trigger a backup run immediately using current settings">
                  <div className="space-y-3">
                    <div className="flex items-center gap-3 flex-wrap">
                      <button onClick={runBackupNow} disabled={backupRunning}
                        className="bg-gray-700 hover:bg-gray-600 disabled:opacity-50 text-white text-sm rounded-lg px-4 py-2 transition-colors">
                        {backupRunning ? 'Running…' : 'Run Backup Now'}
                      </button>
                      {!backupsLoaded && !backupRunning && (
                        <button onClick={loadBackups} className="text-xs text-white hover:text-white underline">Show snapshots</button>
                      )}
                    </div>
                    {backupResult && (
                      <p className={`text-xs ${backupResult.startsWith('Error') ? 'text-red-400' : 'text-green-400'}`}>{backupResult}</p>
                    )}
                    {backupsLoaded && (
                      <div className="space-y-1">
                        {backups.length === 0 ? <p className="text-xs text-white">No snapshots found.</p> : backups.map(b => (
                          <SnapshotRestoreRow key={b.name} snapshot={b} onRestored={(name, result) => setSnapshotRestoreResult({ name, result })} />
                        ))}
                      </div>
                    )}
                    {snapshotRestoreResult && (
                      <div className="text-xs space-y-1 bg-gray-800/60 rounded-lg p-3">
                        <p className="text-white">Restored from {snapshotRestoreResult.name}:</p>
                        {Object.entries(snapshotRestoreResult.result).map(([k, v]) => (
                          <p key={k}>
                            <span className="text-white">{k}:</span>{' '}
                            <span className={v.startsWith('error') || v.startsWith('not found') ? 'text-red-400' : 'text-green-400'}>{v}</span>
                          </p>
                        ))}
                        <p className="text-amber-400 mt-1">Restart the service to apply any config changes.</p>
                      </div>
                    )}
                  </div>
                </Field>
                <Field label="Export bundle" hint="Download pktpcap.db + config.yaml as a .tar.gz">
                  <div className="flex items-center gap-3 flex-wrap">
                    {!exportPrompt ? (
                      <button onClick={() => { setExportPassword(''); setExportError(null); setExportPrompt(true) }}
                        className="bg-gray-700 hover:bg-gray-600 text-white text-sm rounded-lg px-4 py-2 transition-colors">
                        Download Export
                      </button>
                    ) : (
                      <div className="flex flex-col gap-2 w-full">
                        <p className="text-xs text-amber-300/90">
                          This bundle contains the database <em>and</em> config.yaml — every encrypted secret plus the
                          key that decrypts them. Confirm your password to download it, then store it as carefully as
                          you would the secrets themselves.
                        </p>
                        <div className="flex items-center gap-2 flex-wrap">
                          <input type="password" value={exportPassword} autoComplete="current-password"
                            onChange={e => setExportPassword(e.target.value)}
                            onKeyDown={e => { if (e.key === 'Enter' && exportPassword) runExport() }}
                            placeholder="Your current password"
                            className="bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white" />
                          <button onClick={runExport} disabled={exportRunning || !exportPassword}
                            className="bg-gray-700 hover:bg-gray-600 disabled:opacity-50 text-white text-sm rounded-lg px-4 py-2 transition-colors">
                            {exportRunning ? 'Generating…' : 'Confirm & Download'}
                          </button>
                          <button onClick={() => { setExportPrompt(false); setExportPassword(''); setExportError(null) }}
                            className="text-white hover:text-white text-sm border border-gray-700 rounded-lg px-4 py-2 transition-colors">
                            Cancel
                          </button>
                        </div>
                      </div>
                    )}
                    {exportError && <span className="text-xs text-red-400">{exportError}</span>}
                  </div>
                </Field>
                <Field label="Restore from bundle" hint="Upload a pktpcap export .tar.gz to restore SQLite and config. Restart service after restore.">
                  <div className="space-y-3">
                    <div className="flex items-center gap-3 flex-wrap">
                      <label className="bg-gray-700 hover:bg-gray-600 text-white text-sm rounded-lg px-4 py-2 transition-colors cursor-pointer">
                        {importFile ? importFile.name : 'Choose .tar.gz…'}
                        <input
                          type="file"
                          accept=".tar.gz,.tgz"
                          className="hidden"
                          onChange={e => {
                            setImportFile(e.target.files?.[0] ?? null)
                            setImportResult(null)
                            setImportError(null)
                          }}
                        />
                      </label>
                      <button onClick={runImport} disabled={!importFile || importRunning || importFiles.size === 0}
                        className="bg-amber-700 hover:bg-amber-600 disabled:opacity-50 text-white text-sm rounded-lg px-4 py-2 transition-colors">
                        {importRunning ? 'Restoring…' : 'Restore'}
                      </button>
                    </div>
                    <div className="flex flex-wrap gap-4 text-xs text-white">
                      {ALL_BUNDLE_FILES.map(f => (
                        <label key={f} className="flex items-center gap-1.5 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={importFiles.has(f)}
                            onChange={() => setImportFiles(prev => {
                              const next = new Set(prev)
                              if (next.has(f)) next.delete(f); else next.add(f)
                              return next
                            })}
                            className="accent-amber-600"
                          />
                          <span className="font-mono">{f}</span>
                        </label>
                      ))}
                    </div>
                    {importError && <p className="text-xs text-red-400">{importError}</p>}
                    {importResult && (
                      <div className="text-xs space-y-1">
                        {Object.entries(importResult).map(([k, v]) => (
                          <p key={k}>
                            <span className="text-white capitalize">{k}:</span>{' '}
                            <span className={v.startsWith('error') ? 'text-red-400' : 'text-green-400'}>{v}</span>
                          </p>
                        ))}
                        <p className="text-amber-400 mt-1">Restart the service to apply any config changes.</p>
                      </div>
                    )}
                  </div>
                </Field>
              </Section>
            )}
          </div>
        </div>
      )}

      {/* Notifications */}
      {tab === 'notifications' && (
        <Section title="Notifications" onSave={notifySave.save} saving={notifySave.saving} saved={notifySave.saved} error={notifySave.error}
          help={{
            title: 'Notifications — How It Works',
            content: <>
              <p>These five channels — Slack, Email, PagerDuty, generic Webhook, and TraceCat SOAR — are available for future alerting. <span className="text-gray-300 font-medium">Send Test</span> is a real dispatch, not a dry run — it posts to Slack, sends actual SMTP, fires a PagerDuty event, etc., using whatever's currently saved above.</p>
              <p><span className="text-gray-300 font-medium">Webhook payload template</span> is Jinja2 — reference <code className="text-gray-400">alert_name</code>, <code className="text-gray-400">message</code>, <code className="text-gray-400">severity</code>, and <code className="text-gray-400">fired_at</code>.</p>
            </>,
          }}
        >
          {/* Slack */}
          <div className="pt-2 pb-1">
            <p className="text-xs font-semibold text-white uppercase tracking-wider">Slack</p>
          </div>
          <Field label="Enable Slack">
            <Toggle value={bool('notify_slack_enabled')} onChange={v => set('notify_slack_enabled', v)} />
          </Field>
          {bool('notify_slack_enabled') && (
            <>
              <Field label="Webhook URL">
                <TextInput value={str('notify_slack_webhook_url')} onChange={v => set('notify_slack_webhook_url', v)} placeholder="https://hooks.slack.com/services/…" secret mono />
              </Field>
              <Field label="Channel" hint="Override channel (optional)">
                <TextInput value={str('notify_slack_channel', '#alerts')} onChange={v => set('notify_slack_channel', v)} placeholder="#alerts" />
              </Field>
              <SendTestButton channel="slack" />
            </>
          )}

          {/* Email */}
          <div className="pt-4 pb-1">
            <p className="text-xs font-semibold text-white uppercase tracking-wider">Email (SMTP)</p>
          </div>
          <Field label="Enable email">
            <Toggle value={bool('notify_email_enabled')} onChange={v => set('notify_email_enabled', v)} />
          </Field>
          {bool('notify_email_enabled') && (
            <>
              <Field label="SMTP host"><TextInput value={str('notify_email_smtp_host')} onChange={v => set('notify_email_smtp_host', v)} placeholder="smtp.yourorg.com" mono /></Field>
              <Field label="SMTP port"><NumberInput value={num('notify_email_smtp_port', 587)} onChange={v => set('notify_email_smtp_port', v)} min={1} max={65535} /></Field>
              <Field label="Use TLS"><Toggle value={bool('notify_email_smtp_tls', true)} onChange={v => set('notify_email_smtp_tls', v)} /></Field>
              <Field label="Username"><TextInput value={str('notify_email_username')} onChange={v => set('notify_email_username', v)} mono /></Field>
              <Field label="Password"><TextInput value={str('notify_email_password')} onChange={v => set('notify_email_password', v)} secret /></Field>
              <Field label="From address"><TextInput value={str('notify_email_from')} onChange={v => set('notify_email_from', v)} placeholder="pktpcap@yourorg.com" /></Field>
              <Field label="Default to" hint="Comma-separated email addresses">
                <TextInput
                  value={Array.isArray(settings['notify_email_default_to']) ? (settings['notify_email_default_to'] as string[]).join(', ') : ''}
                  onChange={v => set('notify_email_default_to', v.split(',').map(s => s.trim()).filter(Boolean))}
                  placeholder="noc@yourorg.com, security@yourorg.com"
                />
              </Field>
              <SendTestButton channel="email" />
            </>
          )}

          {/* PagerDuty */}
          <div className="pt-4 pb-1">
            <p className="text-xs font-semibold text-white uppercase tracking-wider">PagerDuty</p>
          </div>
          <Field label="Enable PagerDuty">
            <Toggle value={bool('notify_pagerduty_enabled')} onChange={v => set('notify_pagerduty_enabled', v)} />
          </Field>
          {bool('notify_pagerduty_enabled') && (
            <>
              <Field label="Integration key" hint="Events API v2 integration key">
                <TextInput value={str('notify_pagerduty_integration_key')} onChange={v => set('notify_pagerduty_integration_key', v)} secret mono />
              </Field>
              <SendTestButton channel="pagerduty" />
            </>
          )}

          {/* Webhook */}
          <div className="pt-4 pb-1">
            <p className="text-xs font-semibold text-white uppercase tracking-wider">Webhook</p>
          </div>
          <Field label="Enable webhook">
            <Toggle value={bool('notify_webhook_enabled')} onChange={v => set('notify_webhook_enabled', v)} />
          </Field>
          {bool('notify_webhook_enabled') && (
            <>
              <Field label="URL">
                <TextInput value={str('notify_webhook_url')} onChange={v => set('notify_webhook_url', v)} placeholder="https://yourservice.com/pktpcap-alert" mono />
              </Field>
              <Field label="Method">
                <SelectInput value={str('notify_webhook_method', 'POST')} onChange={v => set('notify_webhook_method', v)}
                  options={[{ value: 'POST', label: 'POST' }, { value: 'PUT', label: 'PUT' }]} />
              </Field>
              <Field label="Payload template" hint="Jinja2 template; vars: alert_name, message, severity, fired_at">
                <textarea value={str('notify_webhook_payload_template')} onChange={e => set('notify_webhook_payload_template', e.target.value)}
                  rows={4} className="w-full bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white font-mono focus:outline-hidden focus:ring-2 focus:ring-sky-500" />
              </Field>
              <SendTestButton channel="webhook" />
            </>
          )}

          {/* TraceCat */}
          <div className="pt-2 pb-1">
            <p className="text-sm font-medium text-white">TraceCat SOAR</p>
          </div>
          <Field label="Enable TraceCat">
            <Toggle value={bool('notify_tracecat_enabled')} onChange={v => set('notify_tracecat_enabled', v)} />
          </Field>
          {bool('notify_tracecat_enabled') && (
            <>
              <Field label="Webhook URL" hint="Paste the workflow webhook URL from TraceCat → Workflow → Trigger">
                <TextInput value={str('notify_tracecat_webhook_url')} onChange={v => set('notify_tracecat_webhook_url', v)} placeholder="https://tracecat.yourorg.com/api/v1/webhooks/…" mono />
              </Field>
              <Field label="API token" hint="Bearer token for TraceCat API authentication (optional if webhook is public)">
                <TextInput value={str('notify_tracecat_api_token')} onChange={v => set('notify_tracecat_api_token', v)} secret />
              </Field>
              <SendTestButton channel="tracecat" />
            </>
          )}
        </Section>
      )}

      {/* User Keys */}
      {tab === 'resonance' && (
        <>
        <Section title="Resonance" onSave={resonanceSave.save} saving={resonanceSave.saving} saved={resonanceSave.saved} error={resonanceSave.error}
          help={{
            title: 'Resonance — How It Works',
            content: <>
              <p>Resonance is the shared assistant surface for the pkt suite. It mounts as a launcher in the corner of every page, but the assistant itself runs on the resonance server rather than inside pktPCAP.</p>
              <p><span className="text-gray-300 font-medium">Resonance AI Interface Server</span> is the interface resonance serves embeds from — <span className="text-amber-500 font-medium">not its admin portal</span>, which usually answers on a different address and will look almost right: it serves <code>embed.js</code> too, and only fails later with a &ldquo;not found&rdquo; on the session call. Whatever is typed into SETTINGS → ENROLL → Enroll Embed Server on resonance goes here character for character, because <code>embed.js</code> derives its own origin from that string. Leave the port off if it sits behind a reverse proxy.</p>
              <p><span className="text-gray-300 font-medium">pktPCAP&rsquo;s own address</span> is what a browser types to reach this app, and it is the string that has to appear on the resonance key&rsquo;s origins list. Leave it blank and pktPCAP works it out from the request — correct for a direct install, and wrong behind a reverse proxy, where it sees the internal address rather than the one users type.</p>
              <p><span className="text-gray-300 font-medium">pktPCAP never sends your login credentials.</span> It vouches for whoever is signed in and receives a short-lived, single-use code the browser spends on opening the widget. The key below never reaches the browser.</p>
              <p><span className="text-gray-300 font-medium">The panel&rsquo;s insides belong to resonance.</span> It is an iframe served from resonance&rsquo;s own origin, so pktPCAP cannot restyle it or move its controls — where the buttons sit is a resonance change. What pktPCAP can do is make the panel bigger, with <span className="text-gray-300 font-medium">Panel size</span>, which is usually what &ldquo;more room to read&rdquo; actually needs.</p>
              <p><span className="text-amber-500 font-medium">What the assistant will discuss is configured in resonance, not here.</span> The subjects it will engage with are set by the profile the key is authorised against.</p>
              <p><span className="text-gray-300 font-medium">The assistant can read the capture catalogue.</span> Which captures exist, what each was called, its size, source, owner and state, the catalogue summary, and pktPCAP&rsquo;s own diagnostic log. Each call is made by this page on the session of whoever is signed in, so it reaches only what that person could already open. The list is published at <code>/.well-known/resonance.json</code> and is fixed in the code rather than configurable — but it is inert unless <span className="text-gray-300 font-medium">Enabled</span> is on and the person&rsquo;s role is above <span className="text-gray-300 font-medium">No access</span> below.</p>
              <p><span className="text-amber-500 font-medium">It cannot read a capture.</span> No packet, header or payload is returned by anything on that list — the assistant sees the catalogue, never the contents. Reading a capture stays a deliberate act a person performs by downloading it here.</p>
              <p><span className="text-gray-300 font-medium">Nothing it can call changes anything</span>, which is why there is no <span className="text-gray-300 font-medium">Read and write</span> level on this app. pktPCAP&rsquo;s only state changes are deleting a capture, sharing one, and accepting an upload, and none of the three belongs to an assistant — so rather than offer a level that does nothing, the switch below has two positions.</p>
              <p><span className="text-gray-300 font-medium">Access is a per-role switch.</span> <span className="text-gray-300 font-medium">No access</span> hides the launcher from that role entirely; <span className="text-gray-300 font-medium">Allowed</span> lets them open it and read the operations above.</p>
              <p>Answers are capped so a conversation stays readable: a page plus the true count, trimmed again if it would be too large to carry. Documentation is published separately at <code>/api/resonance/docs</code>, so pointing resonance at it keeps what the assistant knows in step with the installed version.</p>
              <p>Resonance must be reachable from the <span className="text-gray-300 font-medium">browser</span>, over HTTPS, with a certificate those browsers already trust. An untrusted certificate produces an empty widget with nothing in the console to explain it.</p>
              <p><span className="text-gray-300 font-medium">pktPCAP also calls resonance directly</span>, server to server, so this host must be able to resolve resonance&rsquo;s name and trust its certificate — the browser doing both is not enough. Python verifies against its own bundled roots rather than the system store, so a certificate signed by an internal CA is trusted by every browser on the network and still rejected here. <span className="text-gray-300 font-medium">CA bundle</span> points it at the system store instead; on Debian and Ubuntu that is <code>/etc/ssl/certs/ca-certificates.crt</code>.</p>
            </>,
          }}
        >
          <Field label="Enabled" hint="Show the launcher to users. Separate from Test Connection on purpose.">
            <Toggle value={bool('resonance_enabled')} onChange={v => set('resonance_enabled', v)} />
          </Field>
          <Field label="Resonance AI Interface Server" hint="The interface server, not the admin portal — they are different addresses.">
            <TextInput value={str('resonance_base_url')} onChange={v => set('resonance_base_url', v)} placeholder="https://resonance.example.com" mono />
          </Field>
          <Field label="Key" hint="Issued by resonance, one per placement. Never sent to the browser.">
            <TextInput value={str('resonance_key')} onChange={v => set('resonance_key', v)} placeholder="e0000000000.…" secret mono />
          </Field>
          <Field label="pktPCAP's own address" hint="What browsers type to reach pktPCAP. Copy it onto the resonance key.">
            <ResonanceOriginField value={str('resonance_origin')} onChange={v => set('resonance_origin', v)} />
          </Field>
          <Field label="CA bundle" hint="Only needed if resonance uses an internal CA. Blank trusts public CAs only.">
            <TextInput value={str('resonance_ca_bundle')} onChange={v => set('resonance_ca_bundle', v)} placeholder="/etc/ssl/certs/ca-certificates.crt" mono />
          </Field>
          <Field label="Who can open it" hint="No access hides the launcher entirely for that role.">
            <div className="space-y-2">
              {['admin', 'analyst', 'viewer'].map(role => (
                <div key={role} className="flex items-center gap-3">
                  <span className="w-20 text-sm text-white">{role}</span>
                  <SelectInput
                    value={resonanceLevel(role)}
                    onChange={v => setResonanceLevel(role, v)}
                    options={[
                      { value: 'none', label: 'No access' },
                      { value: 'read', label: 'Allowed' },
                    ]}
                  />
                </div>
              ))}
            </div>
          </Field>
          <Field label="Placement" hint="Bubble is a launcher in the corner. Inline renders into an element you name instead.">
            <SelectInput
              value={str('resonance_style', 'bubble')}
              onChange={v => set('resonance_style', v)}
              options={[{ value: 'bubble', label: 'Bubble' }, { value: 'inline', label: 'Inline' }]}
            />
          </Field>
          {str('resonance_style', 'bubble') === 'inline' && (
            <Field label="Target element" hint="id of an element that already exists. Without it nothing mounts.">
              <TextInput value={str('resonance_target')} onChange={v => set('resonance_target', v)} mono />
            </Field>
          )}
          <Field label="Side" hint="Which corner the launcher sits in.">
            <SelectInput
              value={str('resonance_side', 'right')}
              onChange={v => set('resonance_side', v)}
              options={[{ value: 'right', label: 'Right' }, { value: 'left', label: 'Left' }]}
            />
          </Field>
          <Field label="Label" hint="Optional text on the launcher.">
            <TextInput value={str('resonance_label')} onChange={v => set('resonance_label', v)} />
          </Field>
          <Field label="Panel size" hint="Width and height of the open panel. Blank uses resonance's defaults.">
            <div className="flex items-center gap-2">
              <TextInput value={str('resonance_width')} onChange={v => set('resonance_width', v)} placeholder="420" mono />
              <span className="text-xs text-gray-500">&times;</span>
              <TextInput value={str('resonance_height')} onChange={v => set('resonance_height', v)} placeholder="640" mono />
            </div>
          </Field>
          <Field label="Open on load" hint="Show the panel expanded rather than waiting for a click.">
            <Toggle value={bool('resonance_open')} onChange={v => set('resonance_open', v)} />
          </Field>
          <Field label="Hide on pages" hint="Comma-separated paths. Listing a page discards conversations on it.">
            <TextInput
              value={((settings['resonance_exclude_paths'] as string[]) ?? ['/login']).join(', ')}
              onChange={v => set('resonance_exclude_paths', v.split(',').map(x => x.trim()).filter(Boolean))}
              mono
            />
          </Field>
        </Section>
        <ResonanceDiagnostics baseUrl={str('resonance_base_url')} keyValue={str('resonance_key')} />
        </>
      )}

      {tab === 'apikeys' && (
        <ApiKeysTab
          lucidToken={str('lucid_api_token')}
          onLucidChange={v => set('lucid_api_token', v)}
          lucidSave={lucidSave}
        />
      )}

      {/* System — version/about info */}
      {tab === 'system' && (
        <div className="space-y-4">
          <UpdatePanel isAdmin={isAdmin} />

          <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-gray-800 grid grid-cols-3 gap-4 items-center">
              <h2 className="text-sm font-semibold text-white">System: {systemInfo?.app_name ?? 'pktPCAP'}</h2>
              <div className="col-span-2">
                <BrandLockup markSize={32} descriptor={null} />
              </div>
            </div>
            <div className="px-6 py-2">
              <Field label="Version">
                <p className="text-sm text-white font-mono">v{systemInfo?.version ?? '—'}</p>
              </Field>
              <Field label="Directory">
                <p className="text-sm text-white font-mono break-all">{systemInfo?.install_dir ?? '—'}</p>
              </Field>
              <Field label="Github">
                {systemInfo?.github ? (
                  <a href={systemInfo.github} target="_blank" rel="noreferrer"
                    className="text-sm text-blue-400 hover:text-blue-300 break-all">{systemInfo.github}</a>
                ) : <p className="text-sm text-white">—</p>}
              </Field>
              <Field label="License">
                <p className="text-sm text-white">{systemInfo?.license ?? '—'}</p>
              </Field>
              <Field label="Developer">
                <p className="text-sm text-white">{systemInfo?.developer ?? '—'}</p>
              </Field>
              <Field label="Contact">
                {systemInfo?.contact ? (
                  <a href={`mailto:${systemInfo.contact}`}
                    className="text-sm text-blue-400 hover:text-blue-300">{systemInfo.contact}</a>
                ) : <p className="text-sm text-white">—</p>}
              </Field>
            </div>
          </div>

          <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-gray-800">
              <h2 className="text-sm font-semibold text-white">Licenses &amp; Copyright</h2>
            </div>
            <div className="px-6 py-4">
              <p className="text-xs text-gray-400 mb-3">
                {systemInfo?.app_name ?? 'pktPCAP'} is built with the following open-source software:
              </p>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-x-6 gap-y-1 text-xs text-gray-300 font-mono">
                {OSS_NOTICES.map(n => (
                  <div key={n.name} className="flex justify-between gap-2">
                    <span>{n.name}</span>
                    <span className="text-gray-500">{n.license}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden px-6 py-6 flex items-center justify-center">
            <img src="barsoftnetware-logo.png" alt="Barsoft Netware" className="h-56 w-auto" />
          </div>
        </div>
      )}

      {/* Captures — pktPCAP-specific, right of the tab divider */}
      {tab === 'captures' && isAdmin && <CapturesTab settings={settings} set={set} save={capturesSave} />}

      {/* Capture Ingest — pktPCAP-specific, right of the tab divider */}
      {tab === 'ingest' && isAdmin && <CaptureIngestTab settings={settings} set={set} save={ingestSave} port={portValue} />}
      </div>
    </div>
    </>

  )
}
