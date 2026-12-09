/**
 * Offline copilot. Answers a handful of common SOC requests from built-in
 * playbooks so the console stays useful without an AI key. Answers are
 * labelled "Local engine" in the UI.
 */
import { extractIndicators } from '../utils/detector';

interface Ctx {
  target?: string;
  docs?: { name: string; text: string }[];
}

export function localAnswer(query: string, ctx: Ctx = {}): string {
  const q = query.toLowerCase();
  const target = ctx.target;

  if (/\b(sigma)\b/.test(q)) return SIGMA;
  if (/\b(suricata|snort|ids rule|network rule)\b/.test(q)) return SURICATA;
  if (/\b(yara)\b/.test(q)) return YARA;
  if (/\b(kql|sentinel|defender)\b/.test(q)) return KQL;
  if (/\b(apt29|midnight blizzard|nobelium|cozy bear)\b/.test(q)) return APT29;
  if (/\b(ransomware|encrypt(ed|ion)? files)\b/.test(q)) return RANSOMWARE;
  if (/\b(phish|phishing|suspicious email)\b/.test(q)) return PHISHING;
  if (/\b(policy|sop|runbook|knowledge|document)\b/.test(q) && ctx.docs?.length) return docSearch(query, ctx.docs);
  if (/\b(help|what can you do)\b/.test(q)) return HELP;

  const found = extractIndicators(query);
  return [
    `I'm running in **local mode**, so I can only answer from built-in playbooks.`,
    found.length
      ? `I spotted ${found.length} indicator${found.length > 1 ? 's' : ''} in your message: ${found
          .map((f) => `\`${f.value}\``)
          .join(', ')}. Type **investigate ${found[0].value}** to run the connectors on it.`
      : target
        ? `Your active target is \`${target}\`. Type **investigate ${target}** to check it against every connector.`
        : '',
    `Things I can do offline: investigations, Sigma / Suricata / YARA / KQL starter rules, phishing and ransomware first-response checklists, APT29 tradecraft, and search inside documents you add to Knowledge.`,
    `For open-ended answers, add a \`GEMINI_API_KEY\` to \`backend/.env\` and restart the backend.`,
  ]
    .filter(Boolean)
    .join('\n\n');
}

function docSearch(query: string, docs: { name: string; text: string }[]): string {
  const words = query
    .toLowerCase()
    .split(/[^a-z0-9.-]+/)
    .filter((w) => w.length > 3 && !STOP.has(w));
  const hits: { doc: string; line: string; score: number }[] = [];
  for (const d of docs) {
    for (const line of d.text.split(/\r?\n/)) {
      const l = line.toLowerCase();
      const score = words.reduce((s, w) => s + (l.includes(w) ? 1 : 0), 0);
      if (score > 0 && line.trim().length > 12) hits.push({ doc: d.name, line: line.trim().slice(0, 240), score });
    }
  }
  hits.sort((a, b) => b.score - a.score);
  if (!hits.length) return `Nothing in your ${docs.length} knowledge document${docs.length > 1 ? 's' : ''} matches that. Try different keywords.`;
  return [
    `Closest passages from your knowledge documents:`,
    ...hits.slice(0, 5).map((h) => `> ${h.line}\n>\n> — *${h.doc}*`),
  ].join('\n\n');
}

const STOP = new Set(['does', 'what', 'with', 'that', 'this', 'from', 'have', 'about', 'which', 'should', 'there', 'policy', 'document']);

const HELP = `Here's what you can ask:

- **investigate 185.220.101.5** — run every connector on an IP, domain, URL, hash or CVE
- **write a Sigma rule for encoded PowerShell**
- **draft a Suricata rule for Cobalt Strike beacons**
- **phishing triage checklist**
- **summarise APT29 tradecraft**

Drop a \`.txt\`, \`.log\`, \`.csv\` or \`.json\` file onto the chat to pull every indicator out of it.`;

const SIGMA = `### Sigma: encoded PowerShell launched by an unusual parent

\`\`\`yaml
title: Encoded PowerShell From Unusual Parent
id: 6c1a3c5e-2f3e-4b8f-9a0f-cipher000001
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith: '\\powershell.exe'
  selection_cli:
    CommandLine|contains:
      - ' -enc '
      - ' -EncodedCommand '
  filter_parents:
    ParentImage|endswith:
      - '\\explorer.exe'
      - '\\cmd.exe'
  condition: selection_img and selection_cli and not filter_parents
falsepositives:
  - Software deployment tools (SCCM, Intune)
level: high
tags:
  - attack.execution
  - attack.t1059.001
\`\`\`

**Tune before production:** baseline your deployment tooling first and add its parent images to the filter.`;

const SURICATA = `### Suricata: HTTP beacon with fixed-interval check-ins

\`\`\`
alert http $HOME_NET any -> $EXTERNAL_NET any (
  msg:"CIPHER possible C2 beacon - short GET with cookie-staged payload";
  flow:established,to_server;
  http.method; content:"GET";
  http.uri; bsize:<32;
  http.cookie; pcre:"/[A-Za-z0-9+\\/]{60,}={0,2}/";
  threshold:type both, track by_src, count 10, seconds 300;
  classtype:trojan-activity; sid:9000101; rev:1;
  metadata:mitre_technique_id T1071.001;
)
\`\`\`

- Replay a known-good PCAP before deploying to catch false positives.
- Pair it with JA3/JA4 fingerprints if your sensor supports them.`;

const YARA = `### YARA starter: packed loader with suspicious imports

\`\`\`
rule CIPHER_Suspicious_Loader
{
  meta:
    description = "PE with injection-related imports and high-entropy section"
    author = "Cipher local engine"
  strings:
    $a1 = "VirtualAllocEx" ascii
    $a2 = "WriteProcessMemory" ascii
    $a3 = "CreateRemoteThread" ascii
    $s1 = "ReflectiveLoader" ascii nocase
  condition:
    uint16(0) == 0x5A4D and filesize < 3MB and
    ( all of ($a*) or $s1 )
}
\`\`\``;

const KQL = `### KQL (Microsoft Sentinel / Defender): rare outbound destinations

\`\`\`kql
DeviceNetworkEvents
| where Timestamp > ago(1d)
| where RemoteIPType == "Public"
| summarize Devices = dcount(DeviceId), Conns = count() by RemoteIP, RemotePort
| where Devices == 1 and Conns > 50
| order by Conns desc
\`\`\`

A single host talking repeatedly to an address no one else uses is a classic beaconing signal.`;

const APT29 = `### APT29 (Midnight Blizzard, Nobelium)

**Who:** Russian state-sponsored espionage group (attributed to the SVR).

**Tradecraft you are most likely to see**
- **T1078.004 Cloud accounts** — password spraying and token theft against Entra ID / M365
- **T1550.001 Application access tokens** — abuse of OAuth apps for persistent mail access
- **T1195.002 Supply chain** — trojanised software updates (SolarWinds, 2020)
- **T1090.003 Multi-hop proxy** — residential proxies and Tor to hide origin

**What to check first**
1. Sign-ins from residential proxy ranges and impossible travel
2. Newly consented OAuth apps with \`Mail.Read\` or \`full_access_as_app\`
3. Service principals with fresh credentials`;

const RANSOMWARE = `### Ransomware: first 30 minutes

1. **Isolate** affected hosts at the network layer (EDR containment). Do not power them off; memory holds keys and evidence.
2. **Stop the spread:** disable the accounts seen on encrypting hosts and block SMB between workstations.
3. **Protect backups:** take them offline or make them immutable now.
4. **Scope:** search for the ransom note filename and the new file extension across the fleet.
5. **Preserve:** capture memory and the ransom note; note the first-seen timestamp.
6. **Escalate** to legal and leadership; check your cyber-insurance notification window.`;

const PHISHING = `### Phishing triage checklist

1. Pull the full headers. Check SPF, DKIM and DMARC results and the real \`Return-Path\`.
2. Extract URLs and attachments. Paste them here and I'll pull out every indicator.
3. Detonate attachments in a sandbox; never on an analyst workstation.
4. Search the mail gateway for the same sender, subject or URL to find other recipients.
5. If anyone clicked: reset their password, revoke sessions and review MFA registrations.
6. Block the sender domain and URLs, then add them to the indicator ledger.`;
