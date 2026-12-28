import { LABS_CATALOG } from '../../shared/labs-catalog';
import {
  HttpTemplate,
  LabDefinition,
  LabId,
  SimulatedHttpResponse,
} from '../../shared/types';
import { renderCopyButton } from '../ui/copy-button';
import { iconSvg } from '../ui/icons';
import { mountTargetApplication } from '../ui/lab-targets';

export type LabFilterKind =
  | 'all'
  | 'Apprentice'
  | 'Practitioner'
  | 'Expert'
  | 'solved'
  | 'unsolved';

export interface LabsViewState {
  activeLabId: LabId | null;
  filter: LabFilterKind;
  searchQuery: string;
}

export interface LabsViewCallbacks {
  getLabRuntime: (labId: LabId) => { patched: boolean; solved: boolean };
  onFilterChange: (filter: LabFilterKind) => void;
  onSearchChange: (query: string) => void;
  onOpenLab: (labId: LabId) => void;
  onCloseLab: () => void;
  onOpenLesson: (labId: LabId) => void;
  onOpenCodeDiff: (lab: LabDefinition) => void;
  onTogglePatched: (labId: LabId, patched: boolean) => Promise<void>;
  onResetLabData: () => Promise<void>;
  onSendTargetRequest: (
    labId: LabId,
    req: HttpTemplate
  ) => Promise<SimulatedHttpResponse>;
  onOpenInSecurityTools: (labId: LabId, req: HttpTemplate) => void;
}

function esc(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function filterLabs(
  filter: LabFilterKind,
  rawQuery: string,
  getLabRuntime: (labId: LabId) => { patched: boolean; solved: boolean }
): LabDefinition[] {
  const needle = rawQuery.trim().toLowerCase();
  return LABS_CATALOG.filter((lab) => {
    const rt = getLabRuntime(lab.id);
    if (filter === 'solved' && !rt.solved) return false;
    if (filter === 'unsolved' && rt.solved) return false;
    if (
      (filter === 'Apprentice' ||
        filter === 'Practitioner' ||
        filter === 'Expert') &&
      lab.difficulty !== filter
    ) {
      return false;
    }
    if (needle) {
      return (
        lab.title.toLowerCase().includes(needle) ||
        lab.owaspCode.toLowerCase().includes(needle) ||
        lab.owaspName.toLowerCase().includes(needle) ||
        lab.targetAppName.toLowerCase().includes(needle)
      );
    }
    return true;
  });
}

function bindCatalogCardEvents(root: HTMLElement, cb: LabsViewCallbacks): void {
  root.querySelectorAll<HTMLElement>('[data-open-lab]').forEach((el) => {
    el.addEventListener('click', () => {
      cb.onOpenLab(el.dataset.openLab as LabId);
    });
  });

  root.querySelectorAll<HTMLElement>('[data-open-lesson]').forEach((el) => {
    el.addEventListener('click', (e) => {
      e.stopPropagation();
      cb.onOpenLesson(el.dataset.openLesson as LabId);
    });
  });
}

export function renderLabsCatalogView(
  container: HTMLElement,
  state: LabsViewState,
  cb: LabsViewCallbacks
): void {
  const labs = filterLabs(state.filter, state.searchQuery, cb.getLabRuntime);

  container.innerHTML = `
    <section class="pa-page-intro">
      <div>
        <span class="pa-kicker">ISOLATED SANDBOX APPLICATIONS</span>
        <h1>Vulnerable Target Labs</h1>
        <p>
          Each card launches a standalone simulated web application. Explore the target app like a normal user—and whenever you need to modify raw HTTP headers, JSON fields, JWTs, or cookies, send the request to the separate <strong>Security Tools</strong> tab (or test via local <code>curl</code> / Burp Suite).
        </p>
      </div>
    </section>

    <section class="pa-curriculum" aria-labelledby="pa-labs-heading">
      <div class="pa-toolbar">
        <div class="pa-toolbar-left">
          <h2 id="pa-labs-heading" class="visually-hidden">Target Application Catalog</h2>
          <div class="pa-chip-group" role="group" aria-label="Filter vulnerable labs">
            ${(
              [
                ['all', `All (${LABS_CATALOG.length})`],
                ['Apprentice', 'Apprentice'],
                ['Practitioner', 'Practitioner'],
                ['Expert', 'Expert'],
                ['unsolved', 'Unsolved'],
                ['solved', 'Solved'],
              ] as Array<[LabFilterKind, string]>
            )
              .map(
                ([key, label]) => `
              <button type="button" class="pa-chip ${state.filter === key ? 'is-active' : ''}" aria-pressed="${state.filter === key}" data-filter="${key}">
                ${label}
              </button>`
              )
              .join('')}
          </div>
        </div>

        <div class="pa-search-wrap">
          ${iconSvg('search', 15)}
          <label for="pa-lab-search" class="visually-hidden">Search vulnerable labs</label>
          <input
            type="search"
            id="pa-lab-search"
            class="pa-search-input"
            placeholder="Search IDOR, SQLi, JWT, SSRF..."
            value="${esc(state.searchQuery)}"
          />
        </div>
      </div>

      <div class="pa-lab-grid" id="pa-lab-grid">
        ${
          labs.length > 0
            ? labs.map((lab) => renderLabCard(lab, cb.getLabRuntime(lab.id))).join('')
            : `<p class="pa-muted">No labs matched your current filter.</p>`
        }
      </div>
    </section>
  `;

  container.querySelectorAll<HTMLButtonElement>('[data-filter]').forEach((btn) => {
    btn.addEventListener('click', () => {
      cb.onFilterChange((btn.dataset.filter as LabFilterKind) || 'all');
    });
  });

  const gridEl = container.querySelector<HTMLElement>('#pa-lab-grid');
  const searchEl = container.querySelector<HTMLInputElement>('#pa-lab-search');

  searchEl?.addEventListener('input', () => {
    const query = searchEl.value;
    cb.onSearchChange(query);
    if (gridEl) {
      const nextLabs = filterLabs(state.filter, query, cb.getLabRuntime);
      gridEl.innerHTML =
        nextLabs.length > 0
          ? nextLabs.map((lab) => renderLabCard(lab, cb.getLabRuntime(lab.id))).join('')
          : `<p class="pa-muted">No labs matched your current filter.</p>`;
      bindCatalogCardEvents(gridEl, cb);
    }
  });

  if (gridEl) {
    bindCatalogCardEvents(gridEl, cb);
  }
}

function renderLabCard(
  lab: LabDefinition,
  rt: { patched: boolean; solved: boolean }
): string {
  const diffClass =
    lab.difficulty === 'Apprentice'
      ? 'pa-pill--cyan'
      : lab.difficulty === 'Practitioner'
        ? 'pa-pill--orange'
        : 'pa-pill--crimson';

  return `
    <article class="pa-card ${rt.solved ? 'is-solved' : ''}">
      <header class="pa-card-header">
        <div class="pa-card-pills">
          <span class="pa-pill pa-pill--mono">LAB ${lab.order} · ${esc(lab.owaspCode)}</span>
          <span class="pa-pill ${diffClass}">${esc(lab.difficulty)}</span>
          ${
            rt.solved
              ? `<span class="pa-pill pa-pill--emerald">${iconSvg('check', 11)} SOLVED</span>`
              : ''
          }
          ${
            rt.patched
              ? `<span class="pa-pill pa-pill--emerald">${iconSvg('lock', 11)} PATCHED</span>`
              : ''
          }
        </div>
        <h3 class="pa-card-title">
          <button type="button" class="pa-card-link" data-open-lab="${lab.id}">
            ${esc(lab.title)}
          </button>
        </h3>
      </header>

      <div class="pa-card-content">
        <p class="pa-card-target">Target App: <strong>${esc(lab.targetAppName)}</strong></p>
        <p class="pa-card-desc">${esc(lab.objective)}</p>
      </div>

      <footer class="pa-card-footer">
        <button type="button" class="pa-btn pa-btn--primary pa-btn--xs" data-open-lab="${lab.id}">
          ${iconSvg('globe', 13)}
          <span>Open Target App</span>
        </button>

        <button type="button" class="pa-btn pa-btn--ghost pa-btn--xs" data-open-lesson="${lab.id}">
          ${iconSvg('book', 12)}
          <span>Read Lesson</span>
        </button>
      </footer>
    </article>
  `;
}

export async function renderActiveLabView(
  container: HTMLElement,
  lab: LabDefinition,
  cb: LabsViewCallbacks
): Promise<void> {
  const rt = cb.getLabRuntime(lab.id);
  let lastRequest: HttpTemplate = structuredClone(lab.baselineRequest);

  const diffClass =
    lab.difficulty === 'Apprentice'
      ? 'pa-pill--cyan'
      : lab.difficulty === 'Practitioner'
        ? 'pa-pill--orange'
        : 'pa-pill--crimson';

  container.innerHTML = `
    <div class="pa-lab-workspace">
      <aside class="pa-lab-mission" aria-label="Lab instructions and controls">
        <button type="button" class="pa-back-link" id="pa-back-labs">
          ${iconSvg('arrow-left', 14)}
          <span>All Vulnerable Labs</span>
        </button>

        <div class="pa-pill-row">
          <span class="pa-pill pa-pill--mono">LAB #${lab.order} · ${esc(lab.owaspCode)}</span>
          <span class="pa-pill ${diffClass}">${esc(lab.difficulty)}</span>
          <span id="pa-lab-solved-pill" class="pa-pill ${rt.solved ? 'pa-pill--emerald' : ''}">
            ${rt.solved ? `${iconSvg('check', 11)} SOLVED` : 'UNSOLVED'}
          </span>
        </div>

        <h1 class="pa-lab-title">${esc(lab.title)}</h1>
        <p class="pa-lab-brief">${esc(lab.briefing)}</p>

        <div class="pa-mission-goal">
          <span class="pa-kicker">LAB GOAL</span>
          <p>${esc(lab.objective)}</p>
        </div>

        <div class="pa-defense-card">
          <div class="pa-defense-head">
            <span class="pa-kicker">TARGET SERVER CODE MODE</span>
            <button type="button" class="pa-btn pa-btn--ghost pa-btn--xs" id="pa-view-code-diff">
              ${iconSvg('code', 12)}
              <span>Inspect Code Fix Diff</span>
            </button>
          </div>
          <div class="pa-mode-switch" role="group" aria-label="Target server defense mode">
            <button
              type="button"
              class="pa-mode-opt ${!rt.patched ? 'is-vuln-active' : ''}"
              id="pa-set-vuln"
              aria-pressed="${!rt.patched}"
            >
              ${iconSvg('unlock', 13)}
              <span>Vulnerable</span>
            </button>
            <button
              type="button"
              class="pa-mode-opt ${rt.patched ? 'is-patch-active' : ''}"
              id="pa-set-patched"
              aria-pressed="${rt.patched}"
            >
              ${iconSvg('lock', 13)}
              <span>Patched</span>
            </button>
          </div>
          <p class="pa-muted">
            ${
              rt.patched
                ? 'Server is running the remediated code. Verify that previously working payloads are now rejected.'
                : 'Server is running the intentionally flawed code so you can observe and solve the issue.'
            }
          </p>
        </div>

        <section class="pa-accordion" aria-label="Guided lab hints">
          ${lab.hints
            .map(
              (h) => `
            <details class="pa-accordion-item">
              <summary><span class="pa-summary-label">Hint ${h.level}: ${esc(h.title)}</span></summary>
              <div class="pa-accordion-body">
                <p>${esc(h.detail)}</p>
                ${
                  h.repeaterPreset
                    ? `<button type="button" class="pa-btn pa-btn--secondary pa-btn--xs" data-hint-preset="${h.level}">
                        ${iconSvg('wrench', 12)}
                        <span>Load Sample Request in Security Tools →</span>
                      </button>`
                    : ''
                }
              </div>
            </details>`
            )
            .join('')}
        </section>

        <div class="pa-mission-actions">
          <button type="button" class="pa-btn pa-btn--secondary pa-btn--sm" id="pa-goto-lesson">
            ${iconSvg('book', 14)}
            <span>Read Full Lesson</span>
          </button>
          <button type="button" class="pa-btn pa-btn--ghost pa-btn--sm" id="pa-reset-lab">
            ${iconSvg('refresh', 14)}
            <span>Reset Lab Data</span>
          </button>
        </div>
      </aside>

      <div class="pa-target-stage">
        <div id="pa-lab-flag-banner" class="pa-flag-banner" ${rt.solved ? '' : 'hidden'}>
          ${iconSvg('flag', 15)}
          <span>Lab Solved! Switch <strong>Target Server Code Mode</strong> to <strong>Patched</strong> on the left to verify the fix, or click <strong>Inspect Code Fix Diff</strong> to compare the server code.</span>
        </div>

        <section class="pa-browser-frame" aria-label="Simulated target web application">
          <header class="pa-browser-chrome">
            <div class="pa-browser-dots" aria-hidden="true">
              <span></span><span></span><span></span>
            </div>
            <span class="pa-pill ${rt.patched ? 'pa-pill--emerald' : 'pa-pill--crimson'}">
              ${rt.patched ? 'TARGET APP · PATCHED' : 'TARGET APP · VULNERABLE'}
            </span>
            <div class="pa-browser-address">
              <code id="pa-browser-url">http://127.0.0.1:3000${esc(lab.baselineRequest.path)}</code>
              ${renderCopyButton({
                targetId: 'pa-browser-url',
                ariaLabel: 'Copy target endpoint URL',
              })}
            </div>
          </header>

          <div class="pa-browser-viewport" id="pa-target-mount"></div>
        </section>

        <section class="pa-traffic-bridge" aria-label="Captured HTTP request handoff">
          <div class="pa-bridge-summary">
            <div>
              <span class="pa-kicker">LATEST APP HTTP REQUEST</span>
              <code id="pa-bridge-req-line">${esc(lab.baselineRequest.method)} ${esc(lab.baselineRequest.path)}</code>
            </div>

            <div class="pa-target-row">
              <span id="pa-bridge-status" class="pa-pill pa-pill--mono">READY</span>
              <button type="button" class="pa-btn pa-btn--primary pa-btn--sm" id="pa-open-in-tools">
                ${iconSvg('wrench', 14)}
                <span>Inspect &amp; Edit in Security Tools →</span>
              </button>
            </div>
          </div>

          <details class="pa-accordion-item pa-raw-details">
            <summary><span class="pa-summary-label">Peek at Raw HTTP Response &amp; Server Trace</span></summary>
            <div class="pa-accordion-body">
              <div id="pa-bridge-trace" class="pa-trace-banner">Interact with the app above to capture traffic.</div>
              <pre class="pa-code-box" id="pa-bridge-raw">Waiting for target application request...</pre>
            </div>
          </details>
        </section>
      </div>
    </div>
  `;

  container.querySelector('#pa-back-labs')?.addEventListener('click', () => cb.onCloseLab());
  container
    .querySelector('#pa-goto-lesson')
    ?.addEventListener('click', () => cb.onOpenLesson(lab.id));
  container
    .querySelector('#pa-view-code-diff')
    ?.addEventListener('click', () => cb.onOpenCodeDiff(lab));

  container.querySelector('#pa-set-vuln')?.addEventListener('click', async () => {
    if (!rt.patched) return;
    await cb.onTogglePatched(lab.id, false);
  });

  container.querySelector('#pa-set-patched')?.addEventListener('click', async () => {
    if (rt.patched) return;
    await cb.onTogglePatched(lab.id, true);
  });

  container.querySelector('#pa-reset-lab')?.addEventListener('click', async () => {
    await cb.onResetLabData();
  });

  container.querySelectorAll<HTMLButtonElement>('[data-hint-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const lvl = Number(btn.dataset.hintPreset);
      const hint = lab.hints.find((h) => h.level === lvl);
      const preset = hint?.repeaterPreset || lab.exploitRequest;
      cb.onOpenInSecurityTools(lab.id, structuredClone(preset));
    });
  });

  container.querySelector('#pa-open-in-tools')?.addEventListener('click', () => {
    cb.onOpenInSecurityTools(lab.id, structuredClone(lastRequest));
  });

  const urlEl = container.querySelector('#pa-browser-url') as HTMLElement;
  const reqLineEl = container.querySelector('#pa-bridge-req-line') as HTMLElement;
  const statusEl = container.querySelector('#pa-bridge-status') as HTMLElement;
  const traceEl = container.querySelector('#pa-bridge-trace') as HTMLElement;
  const rawEl = container.querySelector('#pa-bridge-raw') as HTMLElement;
  const flagBanner = container.querySelector('#pa-lab-flag-banner') as HTMLElement;
  const solvedPill = container.querySelector('#pa-lab-solved-pill') as HTMLElement;

  await mountTargetApplication(
    container.querySelector('#pa-target-mount') as HTMLElement,
    lab,
    rt.patched,
    {
      sendRequest: async (req) => {
        lastRequest = structuredClone(req);
        const res = await cb.onSendTargetRequest(lab.id, req);

        urlEl.textContent = `http://127.0.0.1:3000${req.path}`;
        reqLineEl.textContent = `${req.method} ${req.path}`;
        statusEl.textContent = `HTTP ${res.status} · ${res.durationMs}ms`;
        statusEl.className = `pa-pill pa-pill--mono ${
          res.status < 300
            ? 'pa-pill--emerald'
            : res.status < 500
              ? 'pa-pill--orange'
              : 'pa-pill--crimson'
        }`;
        traceEl.textContent = res.trace || `HTTP ${res.status}`;
        const hdrs = Object.entries(res.headers)
          .map(([k, v]) => `${k}: ${v}`)
          .join('\n');
        rawEl.textContent = `HTTP/1.1 ${res.status} ${res.statusText}\n${hdrs}\n\n${res.body}`;

        if (res.capturedFlag) {
          flagBanner.hidden = false;
          solvedPill.className = 'pa-pill pa-pill--emerald';
          solvedPill.innerHTML = `${iconSvg('check', 11)} SOLVED`;
        }
        return res;
      },
    }
  );
}
