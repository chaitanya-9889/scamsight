import { useState } from 'react'
import {
  AlertCircle,
  Link2,
  Loader2,
  Mail,
  MessageSquare,
  ScanSearch,
  Sparkles,
} from 'lucide-react'
import apiClient, { extractApiError } from '../api/client'
import RiskCard from '../components/RiskCard'

const CHANNELS = [
  {
    id: 'url',
    label: 'URL',
    icon: Link2,
    placeholder: 'https://example.com/login or suspicious link...',
    helper: 'Checks lexical/structural URL signals plus cached WHOIS & domain age.',
  },
  {
    id: 'sms',
    label: 'SMS',
    icon: MessageSquare,
    placeholder: 'Paste the suspicious SMS message body (e.g., bank KYC, UPI alert)...',
    helper: 'Evaluates TF-IDF text weights including Indian UPI/KYC/banking scam patterns.',
  },
  {
    id: 'email',
    label: 'Email',
    icon: Mail,
    placeholder: 'Paste the suspicious email subject and body...',
    helper: 'Highlights phishing phrases and credential-harvesting language.',
  },
]

const SAMPLE_PAYLOADS = [
  {
    label: 'Safe URL',
    channel: 'url',
    tone: 'emerald',
    content: 'https://www.google.com',
  },
  {
    label: 'Phishing HTTPS URL',
    channel: 'url',
    tone: 'rose',
    content: 'https://secure-sbi-kyc-update-login.xyz/verify',
  },
  {
    label: 'Indian UPI/KYC Scam SMS',
    channel: 'sms',
    tone: 'amber',
    content:
      'URGENT: Your SBI Bank KYC will expire today. Update PAN & UPI PIN now at http://sbi-kyc-verify.tk or your account will be blocked.',
  },
  {
    label: 'Phishing Email',
    channel: 'email',
    tone: 'rose',
    content:
      'Subject: Urgent Account Verification Required\n\nDear Customer, unusual activity was detected on your corporate banking profile. Verify your login credentials immediately at https://secure-bank-verify-login.xyz/update to prevent suspension.',
  },
]

const SAMPLE_TONE_CLASSES = {
  emerald: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20',
  amber: 'border-amber-500/30 bg-amber-500/10 text-amber-300 hover:bg-amber-500/20',
  rose: 'border-rose-500/30 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20',
}

export default function ScanPage() {
  const [channel, setChannel] = useState('url')
  const [content, setContent] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState('')
  const [latestReport, setLatestReport] = useState(null)

  const activeChannel = CHANNELS.find((item) => item.id === channel) || CHANNELS[0]

  const handleChannelChange = (nextChannel) => {
    setChannel(nextChannel)
    setError('')
  }

  const handleApplySample = (sample) => {
    setChannel(sample.channel)
    setContent(sample.content)
    setError('')
  }

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError('')

    const cleaned = content.trim()
    if (!cleaned) {
      setError(`Please enter a ${activeChannel.label} to analyze.`)
      return
    }

    setSubmitting(true)
    try {
      const response = await apiClient.post('/reports/submit', {
        channel,
        content: cleaned,
      })
      setLatestReport(response.data)
    } catch (err) {
      setError(extractApiError(err, 'Failed to analyze submission. Please try again.'))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="mx-auto max-w-5xl px-4 py-8 sm:px-6">
      <div className="mb-6">
        <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-semibold text-cyan-300">
          <ScanSearch className="h-3.5 w-3.5" />
          <span>Multi-Channel Explainable Threat Scanner</span>
        </div>
        <h1 className="mt-3 text-2xl font-bold tracking-tight text-white sm:text-3xl">
          Inspect Suspicious URLs, SMS, or Emails
        </h1>
        <p className="mt-1.5 text-sm text-slate-400">
          Submit an indicator to generate a 0–100 risk score, human-readable red flags, and cached
          WHOIS domain enrichment.
        </p>
      </div>

      <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5 shadow-xl shadow-black/30 sm:p-6">
        {/* Channel Tab Switcher */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
          <div className="inline-flex rounded-xl border border-slate-800 bg-slate-950 p-1">
            {CHANNELS.map((item) => {
              const Icon = item.icon
              const isSelected = channel === item.id
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleChannelChange(item.id)}
                  className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold transition ${
                    isSelected
                      ? 'bg-cyan-500 text-slate-950 shadow-sm'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <Icon className="h-4 w-4" />
                  <span>{item.label}</span>
                </button>
              )
            })}
          </div>
          <p className="text-xs text-slate-400">{activeChannel.helper}</p>
        </div>

        {/* 1-Click Sample Buttons */}
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1 text-xs font-medium text-slate-400">
            <Sparkles className="h-3.5 w-3.5 text-cyan-400" />
            Try Sample:
          </span>
          {SAMPLE_PAYLOADS.map((sample) => (
            <button
              key={sample.label}
              type="button"
              onClick={() => handleApplySample(sample)}
              className={`rounded-lg border px-2.5 py-1 text-xs font-medium transition ${
                SAMPLE_TONE_CLASSES[sample.tone]
              }`}
            >
              {sample.label}
            </button>
          ))}
        </div>

        {error && (
          <div
            role="alert"
            className="mt-4 flex items-start gap-2.5 rounded-xl border border-rose-500/40 bg-rose-500/10 p-3.5 text-xs text-rose-200"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="mt-4 space-y-4">
          {channel === 'url' ? (
            <div>
              <label htmlFor="scan-url-input" className="sr-only">
                URL to analyze
              </label>
              <input
                id="scan-url-input"
                type="text"
                value={content}
                onChange={(e) => setContent(e.target.value)}
                placeholder={activeChannel.placeholder}
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-4 py-3 font-mono text-sm text-white placeholder-slate-500 transition focus:border-cyan-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
              />
            </div>
          ) : (
            <div>
              <label htmlFor="scan-text-input" className="sr-only">
                {activeChannel.label} content to analyze
              </label>
              <textarea
                id="scan-text-input"
                rows={4}
                value={content}
                onChange={(e) => setContent(e.target.value)}
                placeholder={activeChannel.placeholder}
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-4 py-3 text-sm text-white placeholder-slate-500 transition focus:border-cyan-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
              />
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="text-xs text-slate-500">
              Submitted reports are saved as <code className="text-slate-300">Auto-scored</code> in
              your history.
            </span>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-5 py-2.5 text-sm font-semibold text-slate-950 shadow-lg shadow-cyan-500/20 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-60"
            >
              {submitting ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  <span>Analyzing ML &amp; WHOIS...</span>
                </>
              ) : (
                <>
                  <ScanSearch className="h-4 w-4" />
                  <span>Analyze &amp; Submit</span>
                </>
              )}
            </button>
          </div>
        </form>
      </div>

      {latestReport && (
        <section className="mt-8" aria-label="Explainable Risk Card">
          <RiskCard report={latestReport} />
        </section>
      )}
    </div>
  )
}
