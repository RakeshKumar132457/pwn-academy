import {
  base64ToUtf8,
  decodeJwtParts,
  ipv4ToRepresentations,
  signJwtToken,
  utf8ToBase64,
} from '../../shared/crypto-codec';
import {
  BASELINE_SERIALIZED_COOKIE,
  GUEST_WEAK_JWT,
  LABS_CATALOG,
} from '../../shared/labs-catalog';
import {
  HttpMethod,
  HttpTemplate,
  LabId,
  ProxyLogEntry,
  SimulatedHttpResponse,
} from '../../shared/types';
import { iconSvg } from '../ui/icons';
import { initTabsWidget } from '../ui/tabs';
import { showToast } from '../ui/toast';

export type ToolSubTab = 'repeater' | 'history' | 'jwt' | 'utils';

export interface ToolsViewProps {
  activeSubTab: ToolSubTab;
  contextLabId: LabId | null;
  repeaterDraft: HttpTemplate;
  lastResponse: SimulatedHttpResponse | null;
  proxyLogs: ProxyLogEntry[];
}

export interface ToolsViewCallbacks {
  getLabRuntime: (labId: LabId) => { patched: boolean; solved: boolean };
  onReturnToLab: (labId: LabId) => void;
  onContextLabChange: (labId: LabId) => void;
  onTogglePatched: (labId: LabId, patched: boolean) => Promise<void>;
  onSubTabChange: (tab: ToolSubTab) => void;
  onDraftChange: (draft: HttpTemplate) => void;
  onSendRepeater: (
    labId: LabId,
    req: HttpTemplate
  ) => Promise<SimulatedHttpResponse>;
  onClearHistory: () => void;
}

function esc(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function serializeHeaders(headers: Record<string, string>): string {
  return Object.entries(headers)
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n');
}

export function parseHeadersText(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split('\n')) {
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim();
    const val = line.slice(idx + 1).trim();
    if (key) out[key] = val;
  }
  return out;
}

export function buildCurlCommand(
  req: HttpTemplate,
  origin = 'http://127.0.0.1:3000'
): string {
  const parts = [`curl -i -X ${req.method}`];
  for (const [k, v] of Object.entries(req.headers)) {
    parts.push(`-H ${JSON.stringify(`${k}: ${v}`)}`);
  }
  if (req.body && req.method !== 'GET') {
    parts.push(`--data-raw ${JSON.stringify(req.body)}`);
  }
  const fullUrl = `${origin}${req.path.startsWith('/') ? req.path : `/${req.path}`}`;
  parts.push(JSON.stringify(fullUrl));
  return parts.join(' ');
}

export function inferLabIdFromPath(pathStr: string, fallback: LabId): LabId {
  if (pathStr.includes('/target/idor/')) return 'idor-billing';
  if (pathStr.includes('/target/jwt/')) return 'jwt-forgery';
  if (pathStr.includes('/target/sqli/')) return 'sqli-union';
  if (pathStr.includes('/target/xss/')) return 'xss-dom-sink';
  if (pathStr.includes('/target/logic/')) return 'logic-checkout';
  if (pathStr.includes('/target/misconfig/')) return 'misconfig-debug';
  if (pathStr.includes('/target/xxe/')) return 'xxe-invoice';
  if (pathStr.includes('/target/auth/')) return 'auth-ratelimit';
  if (pathStr.includes('/target/integrity/')) return 'integrity-cookie';
  if (pathStr.includes('/target/ssrf/')) return 'ssrf-imds';
  return fallback;
}

export function renderToolsView(
  container: HTMLElement,
  props: ToolsViewProps,
  cb: ToolsViewCallbacks
): void {
  const contextLab =
    LABS_CATALOG.find((l) => l.id === props.contextLabId) || null;
  const inferredLabId = inferLabIdFromPath(
    props.repeaterDraft.path,
    contextLab?.id || LABS_CATALOG[0].id
  );
  const activeTargetLab =
    LABS_CATALOG.find((l) => l.id === inferredLabId) || LABS_CATALOG[0];
  const activeTargetRt = cb.getLabRuntime(activeTargetLab.id);

  const selectedPresetId = contextLab?.id || activeTargetLab.id;
  const decodedSample = decodeJwtParts(GUEST_WEAK_JWT);
  const imdsIps = ipv4ToRepresentations('169.254.169.254')!;

  const panelIdForSubTab: Record<ToolSubTab, string> = {
    repeater: 'pa-tool-panel-repeater',
    history: 'pa-tool-panel-history',
    jwt: 'pa-tool-panel-jwt',
    utils: 'pa-tool-panel-utils',
  };

  const subTabForPanelId: Record<string, ToolSubTab> = {
    'pa-tool-panel-repeater': 'repeater',
    'pa-tool-panel-history': 'history',
    'pa-tool-panel-jwt': 'jwt',
    'pa-tool-panel-utils': 'utils',
  };

  container.innerHTML = `
    <section class="pa-page-intro pa-tools-intro">
      <div>
        <span class="pa-kicker">STANDALONE SECURITY TESTING WORKBENCH</span>
        <h1>Security Tools</h1>
        <p>
          Craft raw HTTP requests, inspect captured traffic, decode JWTs, and convert encodings—completely decoupled from the target web applications so client UI constraints never get mixed up with raw protocol testing.
        </p>
      </div>

      <div class="pa-tools-context-bar">
        ${
          contextLab
            ? `<button type="button" class="pa-btn pa-btn--secondary pa-btn--sm" id="pa-return-lab">
                ${iconSvg('arrow-left', 14)}
                <span>Back to Lab: ${esc(contextLab.targetAppName)}</span>
              </button>`
            : ''
        }

        <button
          type="button"
          class="pa-btn pa-btn--ghost pa-btn--sm pa-tool-mode-btn ${activeTargetRt.patched ? 'is-patched' : 'is-vuln'}"
          id="pa-tool-toggle-mode"
          aria-pressed="${activeTargetRt.patched}"
          data-target-lab="${activeTargetLab.id}"
        >
          ${iconSvg(activeTargetRt.patched ? 'lock' : 'unlock', 13)}
          <span id="pa-tool-mode-label">Target (${esc(activeTargetLab.owaspCode)}): ${
            activeTargetRt.patched ? 'Patched' : 'Vulnerable'
          }</span>
        </button>

        <div class="pa-preset-picker">
          <label for="pa-tool-preset" class="visually-hidden">Load baseline request template</label>
          <select id="pa-tool-preset" class="pa-select">
            ${LABS_CATALOG.map(
              (l) => `
              <option value="${l.id}" ${l.id === selectedPresetId ? 'selected' : ''}>
                Lab #${l.order} (${esc(l.owaspCode)}): ${esc(l.baselineRequest.method)} ${esc(l.baselineRequest.path)}
              </option>`
            ).join('')}
          </select>
          <button type="button" class="pa-btn pa-btn--ghost pa-btn--sm" id="pa-load-preset-btn">
            Load Template
          </button>
        </div>
      </div>
    </section>

    <div class="pa-tabs" id="pa-tools-tabs">
      <div class="pa-tablist" focusgroup="tablist nomemory" aria-label="Security testing utilities">
        <button type="button" id="pa-tab-rep" data-tab-target="pa-tool-panel-repeater" aria-selected="${props.activeSubTab === 'repeater'}" ${props.activeSubTab === 'repeater' ? 'focusgroupstart' : ''}>
          HTTP Repeater
        </button>
        <button type="button" id="pa-tab-hist" data-tab-target="pa-tool-panel-history" aria-selected="${props.activeSubTab === 'history'}" ${props.activeSubTab === 'history' ? 'focusgroupstart' : ''}>
          HTTP Traffic Log (${props.proxyLogs.length})
        </button>
        <button type="button" id="pa-tab-jwt" data-tab-target="pa-tool-panel-jwt" aria-selected="${props.activeSubTab === 'jwt'}" ${props.activeSubTab === 'jwt' ? 'focusgroupstart' : ''}>
          JWT Inspector
        </button>
        <button type="button" id="pa-tab-utils" data-tab-target="pa-tool-panel-utils" aria-selected="${props.activeSubTab === 'utils'}" ${props.activeSubTab === 'utils' ? 'focusgroupstart' : ''}>
          Encoders, IP &amp; Rate-Limit Utils
        </button>
      </div>

      <div class="pa-tabpanels-stack">
        <!-- 1. HTTP Repeater -->
        <div id="pa-tool-panel-repeater" role="tabpanel" aria-labelledby="pa-tab-rep" ${props.activeSubTab === 'repeater' ? '' : 'hidden="until-found"'}>
          <div class="pa-tabpanel-inner">
            <div class="pa-repeater-grid">
              <div class="pa-pane">
                <div class="pa-pane-header">
                  <span class="pa-kicker">RAW HTTP REQUEST BUILDER</span>
                  <div class="pa-pane-actions">
                    <button type="button" class="pa-btn pa-btn--ghost pa-btn--xs" id="pa-rep-copy-curl">
                      ${iconSvg('copy', 12)}
                      <span>Copy as curl</span>
                    </button>
                    <button type="button" class="pa-btn pa-btn--primary pa-btn--sm" id="pa-rep-send">
                      ${iconSvg('send', 14)}
                      <span>Send Request</span>
                    </button>
                  </div>
                </div>

                <div class="pa-rep-url-bar">
                  <label for="pa-rep-method" class="visually-hidden">HTTP Method</label>
                  <select id="pa-rep-method" class="pa-select pa-select--mono">
                    ${(['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as HttpMethod[])
                      .map(
                        (m) =>
                          `<option value="${m}" ${props.repeaterDraft.method === m ? 'selected' : ''}>${m}</option>`
                      )
                      .join('')}
                  </select>
                  <label for="pa-rep-path" class="visually-hidden">Endpoint path and query string</label>
                  <input
                    type="text"
                    id="pa-rep-path"
                    class="pa-input pa-input--mono"
                    value="${esc(props.repeaterDraft.path)}"
                  />
                </div>

                <label for="pa-rep-headers" class="pa-field-label">HTTP Headers (One per line: Header-Name: value)</label>
                <textarea id="pa-rep-headers" class="pa-textarea pa-textarea--mono" rows="5">${esc(
                  serializeHeaders(props.repeaterDraft.headers)
                )}</textarea>

                <label for="pa-rep-body" class="pa-field-label">Request Body (JSON / XML / Text)</label>
                <textarea id="pa-rep-body" class="pa-textarea pa-textarea--mono" rows="7" placeholder="(Empty for GET requests)">${esc(
                  props.repeaterDraft.body
                )}</textarea>
              </div>

              <div class="pa-pane">
                <div class="pa-pane-header">
                  <span class="pa-kicker">SERVER RESPONSE &amp; DIAGNOSTIC TRACE</span>
                  <span id="pa-rep-status-badge" class="pa-pill pa-pill--mono">READY</span>
                </div>

                <div id="pa-rep-flag-banner" class="pa-flag-banner" hidden></div>
                <div id="pa-rep-trace" class="pa-trace-banner">Click "Send Request" to inspect response headers, body, and server security trace.</div>
                <pre class="pa-code-box pa-rep-response-box" id="pa-rep-response">Waiting for request...</pre>
              </div>
            </div>
          </div>
        </div>

        <!-- 2. HTTP Traffic Log -->
        <div id="pa-tool-panel-history" role="tabpanel" aria-labelledby="pa-tab-hist" ${props.activeSubTab === 'history' ? '' : 'hidden="until-found"'}>
          <div class="pa-tabpanel-inner">
            <div class="pa-pane">
              <div class="pa-pane-header">
                <span class="pa-kicker" id="pa-history-caption">CAPTURED HTTP TRAFFIC (SELECT ANY ENTRY TO LOAD IN REPEATER)</span>
                <button type="button" class="pa-btn pa-btn--ghost pa-btn--xs" id="pa-clear-history">Clear Log</button>
              </div>

              <div tabindex="0" role="region" aria-labelledby="pa-history-caption" class="pa-table-wrapper">
                <table
                  class="pa-table pa-history-table"
                  style="--label-2: 'Method'; --label-3: 'Endpoint Path'; --label-4: 'Status'; --label-5: 'Mode'; --label-6: 'Latency'"
                >
                  <thead>
                    <tr>
                      <th scope="col">#</th>
                      <th scope="col">Method</th>
                      <th scope="col">Endpoint Path</th>
                      <th scope="col">Status</th>
                      <th scope="col">Server Mode</th>
                      <th scope="col">Time</th>
                    </tr>
                  </thead>
                  <tbody id="pa-history-tbody">
                    ${renderHistoryRows(props.proxyLogs)}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>

        <!-- 3. JWT Inspector -->
        <div id="pa-tool-panel-jwt" role="tabpanel" aria-labelledby="pa-tab-jwt" ${props.activeSubTab === 'jwt' ? '' : 'hidden="until-found"'}>
          <div class="pa-tabpanel-inner">
            <div class="pa-pane">
              <div class="pa-pane-header">
                <span class="pa-kicker">JWT DECODER &amp; TOKEN BUILDER (MODULE A02)</span>
              </div>

              <label for="pa-jwt-raw" class="pa-field-label">Encoded JWT String (Paste token to decode)</label>
              <div class="pa-target-row">
                <input type="text" id="pa-jwt-raw" class="pa-input pa-input--mono" value="${esc(GUEST_WEAK_JWT)}" />
                <button type="button" class="pa-btn pa-btn--secondary pa-btn--xs" id="pa-jwt-decode">Decode Segments ↓</button>
              </div>

              <div class="pa-two-col">
                <div>
                  <label for="pa-jwt-header" class="pa-field-label">JWT Header JSON</label>
                  <textarea id="pa-jwt-header" class="pa-textarea pa-textarea--mono" rows="4">${esc(
                    JSON.stringify(decodedSample?.header ?? { alg: 'HS256', typ: 'JWT' }, null, 2)
                  )}</textarea>
                </div>
                <div>
                  <label for="pa-jwt-payload" class="pa-field-label">JWT Payload Claims JSON</label>
                  <textarea id="pa-jwt-payload" class="pa-textarea pa-textarea--mono" rows="4">${esc(
                    JSON.stringify(decodedSample?.payload ?? { sub: 'rakesh', role: 'viewer' }, null, 2)
                  )}</textarea>
                </div>
              </div>

              <label for="pa-jwt-secret" class="pa-field-label">HMAC Signing Secret (unused when header "alg" is "none")</label>
              <div class="pa-target-row">
                <input type="text" id="pa-jwt-secret" class="pa-input pa-input--mono" value="secret123" />
                <button type="button" class="pa-btn pa-btn--secondary pa-btn--sm" id="pa-jwt-alg-none">Template: alg:none + admin</button>
                <button type="button" class="pa-btn pa-btn--primary pa-btn--sm" id="pa-jwt-build">Build Token &amp; Load in Repeater →</button>
              </div>
            </div>
          </div>
        </div>

        <!-- 4. Encoders, IP & Rate-Limit Utils -->
        <div id="pa-tool-panel-utils" role="tabpanel" aria-labelledby="pa-tab-utils" ${props.activeSubTab === 'utils' ? '' : 'hidden="until-found"'}>
          <div class="pa-tabpanel-inner">
            <div class="pa-codec-grid">
              <div class="pa-pane">
                <div class="pa-pane-header">
                  <span class="pa-kicker">BASE64 &amp; URL CODEC / COOKIE HELPER (MODULE A08)</span>
                </div>

                <label for="pa-b64-input" class="pa-field-label">Base64 / Plaintext Scratchpad</label>
                <textarea id="pa-b64-input" class="pa-textarea pa-textarea--mono" rows="4">${esc(
                  BASELINE_SERIALIZED_COOKIE
                )}</textarea>

                <div class="pa-target-row">
                  <button type="button" class="pa-btn pa-btn--secondary pa-btn--xs" id="pa-b64-dec">Base64 Decode</button>
                  <button type="button" class="pa-btn pa-btn--secondary pa-btn--xs" id="pa-b64-enc">Base64 Encode</button>
                  <button type="button" class="pa-btn pa-btn--secondary pa-btn--xs" id="pa-url-enc">URL Encode</button>
                  <button type="button" class="pa-btn pa-btn--primary pa-btn--xs" id="pa-inject-cookie">Load as Cookie in Repeater →</button>
                </div>

                <hr class="pa-divider" />

                <div class="pa-pane-header">
                  <span class="pa-kicker">IPV4 ALTERNATE FORMAT CONVERTER (MODULE A10)</span>
                </div>
                <div class="pa-target-row">
                  <label for="pa-ip-input" class="visually-hidden">IPv4 dotted address</label>
                  <input type="text" id="pa-ip-input" class="pa-input pa-input--mono" value="169.254.169.254" />
                  <button type="button" class="pa-btn pa-btn--secondary pa-btn--xs" id="pa-ip-calc">Convert IP</button>
                  <button type="button" class="pa-btn pa-btn--primary pa-btn--xs" id="pa-ip-to-rep">Load Hex IMDS URL in Repeater →</button>
                </div>
                <pre class="pa-code-box" id="pa-ip-out">Dotted : ${imdsIps.dotted}\nHex    : ${imdsIps.hex}  (http://${imdsIps.hex}/latest/meta-data/...)\nDecimal: ${imdsIps.decimal}</pre>
              </div>

              <div class="pa-pane">
                <div class="pa-pane-header">
                  <span class="pa-kicker">RATE-LIMIT HEADER POLICY TESTER (MODULE A07)</span>
                </div>
                <p class="pa-muted">
                  Send sequential PIN verification requests (<code>15..21</code>) against <code>POST /api/target/auth/verify-otp</code> while rotating <code>X-Forwarded-For</code> to compare IP-header rate limiting vs. account-scoped rate limiting.
                </p>
                <div class="pa-target-row">
                  <label for="pa-burst-user" class="visually-hidden">Target account username</label>
                  <input type="text" id="pa-burst-user" class="pa-input pa-input--mono" value="soc_lead" style="max-width:170px" />
                  <button type="button" class="pa-btn pa-btn--primary pa-btn--sm" id="pa-run-otp-sweep">
                    ${iconSvg('zap', 14)}
                    <span>Run Rotating-XFF Sequence (15–21)</span>
                  </button>
                </div>
                <pre class="pa-code-box" id="pa-burst-out">Ready to test rate-limit policy across PINs 15–21...</pre>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  `;

  const tabsCtrl = initTabsWidget(
    container.querySelector('#pa-tools-tabs') as HTMLElement,
    (panelId) => {
      const mapped = subTabForPanelId[panelId];
      if (mapped) cb.onSubTabChange(mapped);
    }
  );

  // Sync without emitting duplicate initial route change
  tabsCtrl.selectTab(panelIdForSubTab[props.activeSubTab], false);

  const mEl = container.querySelector('#pa-rep-method') as HTMLSelectElement;
  const pEl = container.querySelector('#pa-rep-path') as HTMLInputElement;
  const hEl = container.querySelector('#pa-rep-headers') as HTMLTextAreaElement;
  const bEl = container.querySelector('#pa-rep-body') as HTMLTextAreaElement;
  const modeToggleBtn = container.querySelector('#pa-tool-toggle-mode') as HTMLButtonElement | null;

  const refreshModeButtonForPath = (pathStr: string) => {
    if (!modeToggleBtn) return;
    const nextLabId = inferLabIdFromPath(
      pathStr,
      (modeToggleBtn.dataset.targetLab as LabId) || LABS_CATALOG[0].id
    );
    const labObj = LABS_CATALOG.find((l) => l.id === nextLabId) || LABS_CATALOG[0];
    const rt = cb.getLabRuntime(labObj.id);
    modeToggleBtn.dataset.targetLab = labObj.id;
    modeToggleBtn.setAttribute('aria-pressed', String(rt.patched));
    modeToggleBtn.classList.toggle('is-patched', rt.patched);
    modeToggleBtn.classList.toggle('is-vuln', !rt.patched);
    modeToggleBtn.innerHTML = `
      ${iconSvg(rt.patched ? 'lock' : 'unlock', 13)}
      <span id="pa-tool-mode-label">Target (${esc(labObj.owaspCode)}): ${
        rt.patched ? 'Patched' : 'Vulnerable'
      }</span>
    `;
  };

  const populateRepeaterFields = (req: HttpTemplate) => {
    mEl.value = req.method;
    pEl.value = req.path;
    hEl.value = serializeHeaders(req.headers);
    bEl.value = req.body;
    cb.onDraftChange(structuredClone(req));
    refreshModeButtonForPath(req.path);
  };

  const readRepeaterFields = (): HttpTemplate => {
    const draft: HttpTemplate = {
      method: (mEl.value as HttpMethod) || 'GET',
      path: pEl.value.trim() || '/',
      headers: parseHeadersText(hEl.value),
      body: bEl.value,
    };
    cb.onDraftChange(structuredClone(draft));
    refreshModeButtonForPath(draft.path);
    return draft;
  };

  const renderResponsePane = (res: SimulatedHttpResponse) => {
    const badge = container.querySelector('#pa-rep-status-badge') as HTMLElement;
    const trace = container.querySelector('#pa-rep-trace') as HTMLElement;
    const box = container.querySelector('#pa-rep-response') as HTMLElement;
    const flagBanner = container.querySelector('#pa-rep-flag-banner') as HTMLElement;

    badge.textContent = `HTTP ${res.status} ${res.statusText} · ${res.durationMs}ms`;
    badge.className = `pa-pill pa-pill--mono ${
      res.status < 300
        ? 'pa-pill--emerald'
        : res.status < 500
          ? 'pa-pill--orange'
          : 'pa-pill--crimson'
    }`;
    trace.textContent = res.trace || `HTTP ${res.status}`;

    if (res.capturedFlag) {
      flagBanner.hidden = false;
      flagBanner.innerHTML = `${iconSvg('flag', 15)} <span>LAB SOLVED — Auto-verified <code>${esc(res.capturedFlag)}</code></span>`;
    } else {
      flagBanner.hidden = true;
    }

    const hdrs = Object.entries(res.headers)
      .map(([k, v]) => `${k}: ${v}`)
      .join('\n');
    box.textContent = `HTTP/1.1 ${res.status} ${res.statusText}\n${hdrs}\n\n${res.body}`;
  };

  if (props.lastResponse) {
    renderResponsePane(props.lastResponse);
  }

  // Sync draft edits immediately on both input and change so unblurred edits survive route/modal updates
  [mEl, pEl, hEl, bEl].forEach((el) => {
    el.addEventListener('input', () => {
      readRepeaterFields();
    });
    el.addEventListener('change', () => {
      readRepeaterFields();
    });
  });

  if (contextLab) {
    container.querySelector('#pa-return-lab')?.addEventListener('click', () => {
      cb.onReturnToLab(contextLab.id);
    });
  }

  modeToggleBtn?.addEventListener('click', async () => {
    readRepeaterFields();
    const lid = (modeToggleBtn.dataset.targetLab as LabId) || LABS_CATALOG[0].id;
    const current = cb.getLabRuntime(lid);
    await cb.onTogglePatched(lid, !current.patched);
  });

  container.querySelector('#pa-load-preset-btn')?.addEventListener('click', () => {
    const sel = (container.querySelector('#pa-tool-preset') as HTMLSelectElement).value as LabId;
    const chosen = LABS_CATALOG.find((l) => l.id === sel) || LABS_CATALOG[0];
    cb.onContextLabChange(chosen.id);
    populateRepeaterFields(structuredClone(chosen.baselineRequest));
    tabsCtrl.selectTab('pa-tool-panel-repeater', true);
    showToast(`Loaded baseline template for ${chosen.targetAppName}`, 'info', 1800);
  });

  const loadHistoryEntry = (id: number) => {
    const found = props.proxyLogs.find((x) => x.id === id);
    if (!found) return;
    populateRepeaterFields(found.request);
    renderResponsePane(found.response);
    tabsCtrl.selectTab('pa-tool-panel-repeater', true);
  };

  const bindHistoryRows = () => {
    container.querySelectorAll<HTMLElement>('.pa-history-row[data-log-id]').forEach((row) => {
      row.addEventListener('click', () => {
        loadHistoryEntry(Number(row.dataset.logId));
      });
    });
    container.querySelectorAll<HTMLButtonElement>('button[data-load-log]').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        loadHistoryEntry(Number(btn.dataset.loadLog));
      });
    });
  };
  bindHistoryRows();

  const refreshHistoryDom = () => {
    const histTab = container.querySelector('#pa-tab-hist');
    if (histTab) histTab.textContent = `HTTP Traffic Log (${props.proxyLogs.length})`;
    const tbody = container.querySelector('#pa-history-tbody');
    if (tbody) {
      tbody.innerHTML = renderHistoryRows(props.proxyLogs);
      bindHistoryRows();
    }
  };

  container.querySelector('#pa-rep-send')?.addEventListener('click', async () => {
    const req = readRepeaterFields();
    const targetLabId = inferLabIdFromPath(
      req.path,
      props.contextLabId || LABS_CATALOG[0].id
    );
    const res = await cb.onSendRepeater(targetLabId, req);
    renderResponsePane(res);
    refreshHistoryDom();
  });

  container.querySelector('#pa-rep-copy-curl')?.addEventListener('click', async () => {
    const cmd = buildCurlCommand(readRepeaterFields());
    try {
      await navigator.clipboard.writeText(cmd);
      showToast('Copied curl command to clipboard', 'success', 2000);
    } catch {
      showToast(cmd, 'info', 3000);
    }
  });

  container.querySelector('#pa-clear-history')?.addEventListener('click', () => {
    cb.onClearHistory();
    refreshHistoryDom();
  });

  // JWT Inspector events
  const rawIn = container.querySelector('#pa-jwt-raw') as HTMLInputElement;
  const hdrIn = container.querySelector('#pa-jwt-header') as HTMLTextAreaElement;
  const payIn = container.querySelector('#pa-jwt-payload') as HTMLTextAreaElement;
  const secIn = container.querySelector('#pa-jwt-secret') as HTMLInputElement;

  container.querySelector('#pa-jwt-decode')?.addEventListener('click', () => {
    const parsed = decodeJwtParts(rawIn.value);
    if (!parsed) {
      showToast('Could not decode JWT segments', 'danger');
      return;
    }
    hdrIn.value = JSON.stringify(parsed.header, null, 2);
    payIn.value = JSON.stringify(parsed.payload, null, 2);
    showToast('Decoded JWT header and payload', 'info', 1600);
  });

  container.querySelector('#pa-jwt-alg-none')?.addEventListener('click', () => {
    hdrIn.value = JSON.stringify({ alg: 'none', typ: 'JWT' }, null, 2);
    payIn.value = JSON.stringify({ sub: 'rakesh', role: 'admin' }, null, 2);
  });

  container.querySelector('#pa-jwt-build')?.addEventListener('click', () => {
    try {
      const header = JSON.parse(hdrIn.value) as Record<string, unknown>;
      const payload = JSON.parse(payIn.value) as Record<string, unknown>;
      const built = signJwtToken(header, payload, secIn.value);
      rawIn.value = built;
      cb.onContextLabChange('jwt-forgery');
      populateRepeaterFields({
        method: 'GET',
        path: '/api/target/jwt/vault',
        headers: { Authorization: `Bearer ${built}`, Accept: 'application/json' },
        body: '',
      });
      tabsCtrl.selectTab('pa-tool-panel-repeater', true);
      showToast('Loaded built JWT into HTTP Repeater Authorization header', 'success', 2200);
    } catch {
      showToast('Invalid JSON in JWT Header or Payload', 'danger');
    }
  });

  // Codec & Cookie events
  const b64El = container.querySelector('#pa-b64-input') as HTMLTextAreaElement;
  container.querySelector('#pa-b64-dec')?.addEventListener('click', () => {
    try {
      b64El.value = base64ToUtf8(b64El.value);
    } catch {
      showToast('Input is not valid Base64', 'danger');
    }
  });

  container.querySelector('#pa-b64-enc')?.addEventListener('click', () => {
    b64El.value = utf8ToBase64(b64El.value);
  });

  container.querySelector('#pa-url-enc')?.addEventListener('click', () => {
    b64El.value = encodeURIComponent(b64El.value);
  });

  container.querySelector('#pa-inject-cookie')?.addEventListener('click', () => {
    const val = b64El.value.trim();
    const token = val.startsWith('{') ? utf8ToBase64(val) : val;
    cb.onContextLabChange('integrity-cookie');
    populateRepeaterFields({
      method: 'GET',
      path: '/api/target/integrity/export',
      headers: { Cookie: `pa_session=${token}`, Accept: 'application/json' },
      body: '',
    });
    tabsCtrl.selectTab('pa-tool-panel-repeater', true);
    showToast('Loaded pa_session cookie into HTTP Repeater', 'success', 2000);
  });

  // IPv4 Converter events
  const ipIn = container.querySelector('#pa-ip-input') as HTMLInputElement;
  const ipOut = container.querySelector('#pa-ip-out') as HTMLElement;
  container.querySelector('#pa-ip-calc')?.addEventListener('click', () => {
    const rep = ipv4ToRepresentations(ipIn.value);
    if (!rep) {
      ipOut.textContent = 'Enter a valid 4-octet IPv4 address (e.g. 169.254.169.254 or 127.0.0.1).';
      return;
    }
    ipOut.textContent = `Dotted : ${rep.dotted}\nHex    : ${rep.hex}  (http://${rep.hex}/latest/meta-data/...)\nDecimal: ${rep.decimal}`;
  });

  container.querySelector('#pa-ip-to-rep')?.addEventListener('click', () => {
    const rep = ipv4ToRepresentations(ipIn.value) || imdsIps;
    cb.onContextLabChange('ssrf-imds');
    populateRepeaterFields({
      method: 'POST',
      path: '/api/target/ssrf/fetch',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(
        { url: `http://${rep.hex}/latest/meta-data/iam/security-credentials/prod-admin` },
        null,
        2
      ),
    });
    tabsCtrl.selectTab('pa-tool-panel-repeater', true);
    showToast('Loaded hex-encoded metadata URL into HTTP Repeater', 'info', 2200);
  });

  // Rate-Limit Header Policy Tester
  const burstUser = container.querySelector('#pa-burst-user') as HTMLInputElement;
  const burstOut = container.querySelector('#pa-burst-out') as HTMLElement;
  container.querySelector('#pa-run-otp-sweep')?.addEventListener('click', async () => {
    const lines: string[] = [];
    for (let code = 15; code <= 21; code++) {
      const testIp = `198.51.100.${code}`;
      const res = await cb.onSendRepeater('auth-ratelimit', {
        method: 'POST',
        path: '/api/target/auth/verify-otp',
        headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': testIp },
        body: JSON.stringify({ username: burstUser.value, otpCode: String(code) }),
      });
      lines.push(
        `[X-Forwarded-For: ${testIp}] PIN=${code} -> HTTP ${res.status}${
          res.capturedFlag ? ` [SOLVED: ${res.capturedFlag}]` : ''
        }`
      );
      burstOut.textContent = lines.join('\n');
      refreshHistoryDom();
      if (res.status === 200) {
        break;
      }
    }
  });
}

function renderHistoryRows(logs: ProxyLogEntry[]): string {
  if (logs.length === 0) {
    return `<tr><th scope="row">—</th><td colspan="5" class="pa-muted">No HTTP traffic recorded yet. Use any Target App or click Send Request in HTTP Repeater.</td></tr>`;
  }
  return logs
    .slice(0, 30)
    .map((item) => {
      const statusTone =
        item.response.status < 300
          ? 'pa-pill--emerald'
          : item.response.status < 500
            ? 'pa-pill--orange'
            : 'pa-pill--crimson';
      return `
        <tr class="pa-history-row" data-log-id="${item.id}">
          <th scope="row">
            <button
              type="button"
              class="pa-history-load-btn"
              data-load-log="${item.id}"
              aria-label="Load request #${item.id} (${esc(item.request.method)} ${esc(item.request.path)}) into HTTP Repeater"
            >
              #${item.id}
            </button>
          </th>
          <td><code>${esc(item.request.method)}</code></td>
          <td class="pa-cell-path"><code>${esc(item.request.path)}</code></td>
          <td><span class="pa-pill ${statusTone}">${item.response.status}</span></td>
          <td>${item.patchedMode ? 'Patched' : 'Vulnerable'}</td>
          <td>${item.response.durationMs}ms</td>
        </tr>
      `;
    })
    .join('');
}
