import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Globe,
  Info,
  Link2,
  Mail,
  MessageSquare,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react'

const STATUS_BADGE_CLASSES = {
  Submitted: 'border-slate-600 bg-slate-800 text-slate-300',
  'Auto-scored': 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300',
  'Under Review': 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  Confirmed: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
  'False Positive': 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
}

const CHANNEL_META = {
  url: { label: 'URL', icon: Link2 },
  sms: { label: 'SMS', icon: MessageSquare },
  email: { label: 'Email', icon: Mail },
}

function getRiskBand(score) {
  if (score >= 70) {
    return {
      label: 'High Risk',
      textColor: 'text-rose-400',
      strokeColor: '#fb7185',
      barColor: 'bg-rose-500',
      pillClass: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
      Icon: ShieldAlert,
    }
  }
  if (score >= 30) {
    return {
      label: 'Medium Risk',
      textColor: 'text-amber-400',
      strokeColor: '#fbbf24',
      barColor: 'bg-amber-400',
      pillClass: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
      Icon: AlertTriangle,
    }
  }
  return {
    label: 'Low Risk',
    textColor: 'text-emerald-400',
    strokeColor: '#34d399',
    barColor: 'bg-emerald-500',
    pillClass: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
    Icon: ShieldCheck,
  }
}

function formatDateTime(value) {
  if (!value) return 'N/A'
  const dt = new Date(value)
  if (Number.isNaN(dt.getTime())) return String(value)
  return dt.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

export default function RiskCard({ report, onClose }) {
  if (!report) return null

  const numericScore = Math.max(0, Math.min(100, Math.round(Number(report.risk_score ?? 0))))
  const band = getRiskBand(numericScore)
  const BandIcon = band.Icon
  const channelInfo = CHANNEL_META[report.channel] || CHANNEL_META.url
  const ChannelIcon = channelInfo.icon

  const radius = 44
  const circumference = 2 * Math.PI * radius
  const strokeDashoffset = circumference * (1 - numericScore / 100)

  const features = report.risk_features || []
  const maxAbsImpact = Math.max(
    1,
    ...features.map((f) => Math.abs(Number(f.impact_score || 0))),
  )

  const whois = report.whois
  const whoisUnavailable =
    !whois ||
    whois.status === 'WHOIS Unavailable / Privacy Protected' ||
    whois.domain_age_days === null ||
    whois.domain_age_days === undefined

  return (
    <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5 shadow-2xl shadow-black/40 sm:p-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-4">
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800/80 px-2.5 py-1 text-xs font-semibold uppercase tracking-wide text-slate-200">
            <ChannelIcon className="h-3.5 w-3.5 text-cyan-400" />
            {channelInfo.label}
          </span>
          <span
            className={`inline-flex items-center rounded-full border px-2.5 py-1 text-xs font-semibold ${
              STATUS_BADGE_CLASSES[report.status] || STATUS_BADGE_CLASSES.Submitted
            }`}
          >
            {report.status}
          </span>
          <span className="text-xs text-slate-400">Report #{report.id}</span>
        </div>

        <div className="flex items-center gap-3">
          <span className="inline-flex items-center gap-1 text-xs text-slate-400">
            <Clock className="h-3.5 w-3.5" />
            {formatDateTime(report.created_at)}
          </span>
          {onClose && (
            <button
              type="button"
              onClick={onClose}
              aria-label="Close report detail"
              className="rounded-lg border border-slate-700 bg-slate-800 p-1.5 text-slate-400 transition hover:text-white"
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>
      </div>

      {/* Risk Gauge + Submitted Content */}
      <div className="mt-5 grid gap-6 lg:grid-cols-[220px_1fr]">
        <div className="flex flex-col items-center justify-center rounded-xl border border-slate-800 bg-slate-950/70 p-4">
          <div className="relative flex h-28 w-28 items-center justify-center">
            <svg className="h-28 w-28 -rotate-90" viewBox="0 0 112 112" aria-hidden="true">
              <circle
                cx="56"
                cy="56"
                r={radius}
                fill="none"
                stroke="#1e293b"
                strokeWidth="10"
              />
              <circle
                cx="56"
                cy="56"
                r={radius}
                fill="none"
                stroke={band.strokeColor}
                strokeWidth="10"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={strokeDashoffset}
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className={`text-3xl font-extrabold tracking-tight ${band.textColor}`}>
                {numericScore}
              </span>
              <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                / 100
              </span>
            </div>
          </div>

          <div
            className={`mt-3 inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${band.pillClass}`}
          >
            <BandIcon className="h-3.5 w-3.5" />
            <span>{band.label}</span>
          </div>

          <div className="mt-3 w-full">
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
              <div
                className={`h-full rounded-full ${band.barColor}`}
                style={{ width: `${numericScore}%` }}
              />
            </div>
          </div>
        </div>

        <div className="flex flex-col justify-between gap-4">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Analyzed Payload
            </p>
            <div className="mt-2 max-h-36 overflow-y-auto break-words rounded-xl border border-slate-800 bg-slate-950/80 p-3.5 font-mono text-xs leading-relaxed text-slate-200">
              {report.content}
            </div>
          </div>

          {report.channel === 'url' && (
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Globe className="h-4 w-4 text-cyan-400" />
                  <h3 className="text-sm font-semibold text-white">WHOIS &amp; Domain Age</h3>
                </div>
                {whois && (
                  <span
                    className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
                      whoisUnavailable
                        ? 'border-amber-500/30 bg-amber-500/10 text-amber-300'
                        : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                    }`}
                  >
                    {whois.cached ? 'Cached Lookup' : 'Live Lookup'}
                  </span>
                )}
              </div>

              {whoisUnavailable ? (
                <div className="mt-3 flex items-start gap-2.5 rounded-lg border border-amber-500/25 bg-amber-500/10 p-3 text-xs text-amber-200">
                  <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                  <div>
                    <p className="font-semibold">
                      {whois?.status || 'WHOIS Unavailable / Privacy Protected'}
                    </p>
                    <p className="mt-0.5 text-amber-200/80">
                      {whois?.domain ? `Domain: ${whois.domain} — ` : ''}
                      Registration age could not be confirmed; treated as an additional risk signal.
                    </p>
                  </div>
                </div>
              ) : (
                <dl className="mt-3 grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
                  <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                    <dt className="text-slate-400">Domain</dt>
                    <dd className="mt-0.5 truncate font-semibold text-slate-100" title={whois.domain}>
                      {whois.domain}
                    </dd>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                    <dt className="text-slate-400">Registrar</dt>
                    <dd
                      className="mt-0.5 truncate font-semibold text-slate-100"
                      title={whois.registrar || 'Unknown'}
                    >
                      {whois.registrar || 'Unknown'}
                    </dd>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                    <dt className="text-slate-400">Created On</dt>
                    <dd className="mt-0.5 font-semibold text-slate-100">
                      {whois.creation_date
                        ? new Date(whois.creation_date).toLocaleDateString()
                        : 'N/A'}
                    </dd>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                    <dt className="text-slate-400">Domain Age</dt>
                    <dd
                      className={`mt-0.5 font-semibold ${
                        whois.domain_age_days < 30 ? 'text-rose-400' : 'text-emerald-400'
                      }`}
                    >
                      {whois.domain_age_days} days
                    </dd>
                  </div>
                </dl>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Explainable Features */}
      <div className="mt-6 border-t border-slate-800 pt-5">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-white">Why It Was Flagged</h3>
          <span className="text-xs text-slate-400">
            Top {features.length} explainable signal{features.length === 1 ? '' : 's'}
          </span>
        </div>

        {features.length === 0 ? (
          <p className="mt-3 text-sm text-slate-400">
            No individual feature contributions were recorded for this report.
          </p>
        ) : (
          <div className="mt-3 space-y-2.5">
            {features.map((feature) => {
              const impact = Number(feature.impact_score || 0)
              const isRiskDriver = impact > 0
              const widthPct = Math.max(8, Math.round((Math.abs(impact) / maxAbsImpact) * 100))

              return (
                <div
                  key={feature.id || `${feature.feature_name}-${feature.feature_value}`}
                  className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-semibold ${
                          isRiskDriver
                            ? 'border-rose-500/30 bg-rose-500/10 text-rose-300'
                            : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                        }`}
                      >
                        {isRiskDriver ? (
                          <AlertTriangle className="h-3 w-3" />
                        ) : (
                          <CheckCircle2 className="h-3 w-3" />
                        )}
                        {isRiskDriver ? 'Risk Signal' : 'Safe Signal'}
                      </span>
                      <code className="rounded bg-slate-800/90 px-2 py-0.5 text-xs text-cyan-300">
                        {feature.feature_name}
                      </code>
                      <span className="rounded bg-slate-800 px-2 py-0.5 text-xs text-slate-300">
                        {feature.feature_value}
                      </span>
                    </div>
                    <span
                      className={`font-mono text-xs font-semibold ${
                        isRiskDriver ? 'text-rose-400' : 'text-emerald-400'
                      }`}
                    >
                      impact {impact >= 0 ? `+${impact.toFixed(4)}` : impact.toFixed(4)}
                    </span>
                  </div>

                  <p className="mt-2 text-xs leading-relaxed text-slate-300">
                    {feature.description}
                  </p>

                  <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className={`h-full rounded-full ${
                        isRiskDriver ? 'bg-rose-500' : 'bg-emerald-500'
                      }`}
                      style={{ width: `${widthPct}%` }}
                    />
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </div>

      {/* Analyst Review History (when available) */}
      {report.review_logs && report.review_logs.length > 0 && (
        <div className="mt-6 border-t border-slate-800 pt-5">
          <h3 className="text-sm font-semibold text-white">Analyst Review Audit Trail</h3>
          <div className="mt-3 space-y-2">
            {report.review_logs.map((log) => (
              <div
                key={log.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3.5 py-2.5 text-xs"
              >
                <div>
                  <span className="font-semibold text-slate-200">
                    {log.previous_status} &rarr; {log.new_status}
                  </span>
                  {log.notes && <p className="mt-1 text-slate-400">{log.notes}</p>}
                </div>
                <span className="text-slate-500">{formatDateTime(log.reviewed_at)}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
