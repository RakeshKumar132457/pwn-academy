import {
  CHEAT_SHEETS,
  EXTERNAL_RESOURCES,
  SETUP_GUIDES,
} from '../../shared/resources-catalog';
import { ResourceCategory } from '../../shared/types';
import { renderCopyButton } from '../ui/copy-button';
import { iconSvg } from '../ui/icons';

export type ResourceFilter = 'all' | ResourceCategory;

function esc(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function renderResourcesView(
  container: HTMLElement,
  activeFilter: ResourceFilter,
  onFilterChange: (next: ResourceFilter) => void
): void {
  const filteredRefs =
    activeFilter === 'all'
      ? EXTERNAL_RESOURCES
      : EXTERNAL_RESOURCES.filter((r) => r.category === activeFilter);

  container.innerHTML = `
    <section class="pa-page-intro">
      <div>
        <span class="pa-kicker">GUIDES, CHEAT SHEETS &amp; STANDARDS</span>
        <h1>Resources &amp; Reference Library</h1>
        <p>
          Practical setup instructions for external proxy tools, quick-reference remediation cheat sheets, and authoritative industry standards from OWASP, PortSwigger, MITRE, and the IETF.
        </p>
      </div>
    </section>

    <section class="pa-res-block" aria-labelledby="pa-setup-heading">
      <div class="pa-section-head">
        <div>
          <span class="pa-kicker">LOCAL WORKFLOWS</span>
          <h2 id="pa-setup-heading">Local Proxy, CLI &amp; Sandbox Setup</h2>
        </div>
      </div>

      <div class="pa-setup-grid">
        ${SETUP_GUIDES.map(
          (g) => `
          <article class="pa-setup-card">
            <header>
              <span class="pa-pill pa-pill--orange">${esc(g.badge)}</span>
              <h3>${esc(g.title)}</h3>
              <p class="pa-muted">${esc(g.summary)}</p>
            </header>

            <ol class="pa-setup-steps">
              ${g.steps.map((st) => `<li>${esc(st)}</li>`).join('')}
            </ol>

            <div class="pa-code-card">
              <div class="pa-code-card-head">
                <span class="pa-kicker">QUICK COMMANDS</span>
                ${renderCopyButton({
                  targetId: `pa-setup-cmd-${g.id}`,
                  ariaLabel: `Copy commands for ${g.title}`,
                })}
              </div>
              <pre class="pa-code-box"><code id="pa-setup-cmd-${g.id}">${esc(g.commandSnippet)}</code></pre>
            </div>
          </article>
        `
        ).join('')}
      </div>
    </section>

    <section class="pa-res-block" aria-labelledby="pa-cheatsheets-heading">
      <div class="pa-section-head">
        <div>
          <span class="pa-kicker">QUICK REFERENCE</span>
          <h2 id="pa-cheatsheets-heading">Testing &amp; Remediation Cheat Sheets</h2>
        </div>
      </div>

      <div class="pa-accordion">
        ${CHEAT_SHEETS.map(
          (cs) => `
          <details class="pa-accordion-item">
            <summary>
              <span class="pa-summary-label">${esc(cs.title)}</span>
              <span class="pa-pill pa-pill--mono">${esc(cs.category)}</span>
            </summary>
            <div class="pa-accordion-body pa-prose">
              <p>${esc(cs.summary)}</p>
              <ul>
                ${cs.keyPoints.map((kp) => `<li>${esc(kp)}</li>`).join('')}
              </ul>
              <div class="pa-code-card">
                <div class="pa-code-card-head">
                  <span class="pa-kicker">${esc(cs.snippetLabel)}</span>
                  ${renderCopyButton({
                    targetId: `pa-cs-code-${cs.id}`,
                    ariaLabel: `Copy ${cs.snippetLabel}`,
                  })}
                </div>
                <pre class="pa-code-box"><code id="pa-cs-code-${cs.id}">${esc(cs.snippet)}</code></pre>
              </div>
            </div>
          </details>
        `
        ).join('')}
      </div>
    </section>

    <section class="pa-res-block" aria-labelledby="pa-refs-heading">
      <div class="pa-toolbar">
        <div class="pa-toolbar-left">
          <h2 id="pa-refs-heading">Curated Security Standards &amp; Deep Dives</h2>
          <div class="pa-chip-group" role="group" aria-label="Filter external security resources">
            ${(
              [
                ['all', `All (${EXTERNAL_RESOURCES.length})`],
                ['OWASP Standards', 'OWASP Standards'],
                ['Hands-On Practice', 'Hands-On Practice'],
                ['Specs & Taxonomies', 'Specs & Taxonomies'],
                ['Testing Methodology', 'Testing Methodology'],
              ] as Array<[ResourceFilter, string]>
            )
              .map(
                ([key, label]) => `
              <button type="button" class="pa-chip ${activeFilter === key ? 'is-active' : ''}" aria-pressed="${activeFilter === key}" data-res-filter="${key}">
                ${label}
              </button>`
              )
              .join('')}
          </div>
        </div>
      </div>

      <div class="pa-lab-grid">
        ${filteredRefs
          .map(
            (ref) => `
          <article class="pa-card">
            <header class="pa-card-header">
              <div class="pa-card-pills">
                <span class="pa-pill pa-pill--cyan">${esc(ref.category)}</span>
                <span class="pa-pill">${esc(ref.org)}</span>
              </div>
              <h3 class="pa-card-title">
                <a
                  href="${esc(ref.url)}"
                  target="_blank"
                  rel="noopener noreferrer"
                  class="pa-card-link"
                >
                  ${esc(ref.title)}
                </a>
              </h3>
            </header>

            <div class="pa-card-content">
              <p class="pa-card-desc">${esc(ref.description)}</p>
            </div>

            <footer class="pa-card-footer">
              <span class="pa-muted">${esc((ref.relatedLabs || []).join(' · '))}</span>
              <span class="pa-ext-hint" aria-hidden="true">
                Open Resource ${iconSvg('external', 13)}
              </span>
            </footer>
          </article>
        `
          )
          .join('')}
      </div>
    </section>
  `;

  container.querySelectorAll<HTMLButtonElement>('[data-res-filter]').forEach((btn) => {
    btn.addEventListener('click', () => {
      onFilterChange((btn.dataset.resFilter as ResourceFilter) || 'all');
    });
  });
}
