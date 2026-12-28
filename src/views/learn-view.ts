import { LABS_CATALOG } from '../../shared/labs-catalog';
import { getLessonForLab } from '../../shared/lessons-catalog';
import { LabDefinition, LabId } from '../../shared/types';
import { renderCopyButton } from '../ui/copy-button';
import { iconSvg } from '../ui/icons';

export interface LearnViewCallbacks {
  getLabRuntime: (labId: LabId) => { patched: boolean; solved: boolean };
  onSelectLesson: (labId: LabId) => void;
  onLaunchLab: (labId: LabId) => void;
  onOpenSection: (section: 'labs' | 'tools' | 'resources') => void;
}

function esc(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function renderLearnView(
  container: HTMLElement,
  activeLessonId: LabId,
  solvedCount: number,
  cb: LearnViewCallbacks
): void {
  const lab: LabDefinition =
    LABS_CATALOG.find((l) => l.id === activeLessonId) || LABS_CATALOG[0];
  const lesson = getLessonForLab(lab.id);
  const rt = cb.getLabRuntime(lab.id);

  const currentIdx = LABS_CATALOG.findIndex((l) => l.id === lab.id);
  const prevLab = currentIdx > 0 ? LABS_CATALOG[currentIdx - 1] : null;
  const nextLab =
    currentIdx < LABS_CATALOG.length - 1 ? LABS_CATALOG[currentIdx + 1] : null;

  const diffClass =
    lab.difficulty === 'Apprentice'
      ? 'pa-pill--cyan'
      : lab.difficulty === 'Practitioner'
        ? 'pa-pill--orange'
        : 'pa-pill--crimson';

  container.innerHTML = `
    <section class="pa-orientation" aria-label="How this academy is organized">
      <div class="pa-orientation-intro">
        <span class="pa-kicker">WEB SECURITY LEARNING TRACK</span>
        <h1>Learn the Concept, Practice on the App, Test with Separate Tools.</h1>
        <p>
          Everything is separated into four clear spaces so you always know what is a <strong>lesson</strong>, what is a <strong>vulnerable target app</strong>, and what is a <strong>security testing tool</strong>.
        </p>
      </div>

      <div class="pa-pillar-grid">
        <div class="pa-pillar is-current">
          <span class="pa-pillar-step">1 · Learn</span>
          <strong>Read the Lesson &amp; Fix</strong>
          <p>Plain-English walkthroughs, real-world impact, and side-by-side vulnerable vs. remediated code.</p>
        </div>

        <button type="button" class="pa-pillar pa-pillar--action" data-goto-section="labs">
          <span class="pa-pillar-step">2 · Sandbox Labs</span>
          <strong>Explore 10 Vulnerable Apps →</strong>
          <p>Interact with isolated web applications and verify fixes with live Vulnerable ↔ Patched switches.</p>
        </button>

        <button type="button" class="pa-pillar pa-pillar--action" data-goto-section="tools">
          <span class="pa-pillar-step">3 · Security Tools</span>
          <strong>Open HTTP &amp; Token Toolkit →</strong>
          <p>Dedicated request builder, traffic log, JWT decoder, and encoding utilities kept separate from target apps.</p>
        </button>
      </div>
    </section>

    <div class="pa-learn-layout">
      <aside class="pa-lesson-sidebar" aria-label="OWASP Top 10 Lessons">
        <div class="pa-sidebar-head">
          <strong>10-Module Curriculum</strong>
          <span class="pa-pill pa-pill--emerald">${solvedCount} / ${LABS_CATALOG.length} Labs Solved</span>
        </div>

        <ul class="pa-lesson-nav-list">
          ${LABS_CATALOG.map((item) => {
            const itemLesson = getLessonForLab(item.id);
            const itemRt = cb.getLabRuntime(item.id);
            const isSelected = item.id === lab.id;
            return `
              <li>
                <button
                  type="button"
                  class="pa-lesson-nav-btn ${isSelected ? 'is-active' : ''}"
                  data-select-lesson="${item.id}"
                  ${isSelected ? 'aria-current="true"' : ''}
                >
                  <span class="pa-lesson-num">${String(item.order).padStart(2, '0')}</span>
                  <span class="pa-lesson-meta">
                    <span class="pa-lesson-name">${esc(itemLesson.shortTitle)}</span>
                    <span class="pa-lesson-sub">${esc(item.owaspCode)} · ${esc(item.difficulty)}</span>
                  </span>
                  ${
                    itemRt.solved
                      ? `<span class="pa-solved-dot">${iconSvg('check', 13)}<span class="visually-hidden"> (Lab solved)</span></span>`
                      : ''
                  }
                </button>
              </li>
            `;
          }).join('')}
        </ul>
      </aside>

      <article class="pa-lesson-article pa-prose">
        <header class="pa-lesson-header">
          <div class="pa-lesson-header-top">
            <div class="pa-pill-row">
              <span class="pa-pill pa-pill--mono">MODULE ${lab.order} · ${esc(lab.owaspCode)}</span>
              <span class="pa-pill ${diffClass}">${esc(lab.difficulty)}</span>
              <span class="pa-pill">${lesson.readingTimeMin} min read</span>
              ${
                rt.solved
                  ? `<span class="pa-pill pa-pill--emerald">${iconSvg('check', 12)} LAB SOLVED</span>`
                  : ''
              }
            </div>

            <button type="button" class="pa-btn pa-btn--primary pa-btn--sm" data-launch-lab="${lab.id}">
              ${iconSvg('globe', 14)}
              <span>Practice in Sandbox Lab →</span>
            </button>
          </div>

          <h2>${esc(lesson.shortTitle)}</h2>
          <p class="pa-lesson-tagline">${esc(lesson.tagline)}</p>
        </header>

        <section class="pa-lesson-section">
          <h3>What Is This Vulnerability?</h3>
          <p>${esc(lesson.whatIsIt)}</p>
          <blockquote class="pa-callout">
            <strong>Mental Model:</strong> ${esc(lesson.mentalModel)}
          </blockquote>
        </section>

        <section class="pa-lesson-section">
          <h3>How It Works Step by Step</h3>
          <div class="pa-steps-list">
            ${lesson.attackSteps
              .map(
                (st) => `
              <div class="pa-step-card">
                <strong>${esc(st.stepTitle)}</strong>
                <p>${esc(st.explanation)}</p>
                ${st.snippet ? `<pre class="pa-code-box"><code>${esc(st.snippet)}</code></pre>` : ''}
              </div>
            `
              )
              .join('')}
          </div>
        </section>

        <div class="pa-two-col pa-lesson-cards">
          <section class="pa-info-card pa-info-card--warn">
            <h3>Why It Matters (Impact)</h3>
            <ul>
              ${lesson.realWorldImpact.map((pt) => `<li>${esc(pt)}</li>`).join('')}
            </ul>
          </section>

          <section class="pa-info-card pa-info-card--safe">
            <h3>Engineering Defense Rules</h3>
            <ul>
              ${lesson.defenseRules.map((pt) => `<li>${esc(pt)}</li>`).join('')}
            </ul>
          </section>
        </div>

        <section class="pa-lesson-section">
          <div class="pa-section-head">
            <div>
              <span class="pa-kicker">${esc(lab.codeDiff.cwe)} · ${esc(lab.codeDiff.fileLabel)}</span>
              <h3>Code Comparison: Vulnerable vs. Remediated</h3>
            </div>
          </div>
          <p>${esc(lab.codeDiff.remediationSummary)}</p>

          <div class="pa-diff-columns">
            <div class="pa-diff-box pa-diff-box--vuln">
              <header class="pa-diff-box-head">
                <span class="pa-pill pa-pill--crimson">VULNERABLE PATTERN</span>
                ${renderCopyButton({
                  targetId: `pa-vuln-code-${lab.id}`,
                  ariaLabel: 'Copy vulnerable code example',
                })}
              </header>
              <pre><code id="pa-vuln-code-${lab.id}">${esc(lab.codeDiff.vulnerableCode)}</code></pre>
            </div>

            <div class="pa-diff-box pa-diff-box--patched">
              <header class="pa-diff-box-head">
                <span class="pa-pill pa-pill--emerald">REMEDIATED PATTERN</span>
                ${renderCopyButton({
                  targetId: `pa-patch-code-${lab.id}`,
                  ariaLabel: 'Copy remediated code example',
                })}
              </header>
              <pre><code id="pa-patch-code-${lab.id}">${esc(lab.codeDiff.patchedCode)}</code></pre>
            </div>
          </div>
        </section>

        <footer class="pa-lesson-footer">
          <div>
            ${
              prevLab
                ? `<button type="button" class="pa-btn pa-btn--ghost pa-btn--sm" data-select-lesson="${prevLab.id}">
                    ${iconSvg('arrow-left', 14)}
                    <span>Module ${prevLab.order}</span>
                  </button>`
                : ''
            }
          </div>

          <div class="pa-target-row">
            <button type="button" class="pa-btn pa-btn--primary" data-launch-lab="${lab.id}">
              ${iconSvg('globe', 15)}
              <span>Open Lab: ${esc(lab.targetAppName)}</span>
            </button>
            ${
              nextLab
                ? `<button type="button" class="pa-btn pa-btn--secondary pa-btn--sm" data-select-lesson="${nextLab.id}">
                    <span>Next: Module ${nextLab.order}</span>
                    ${iconSvg('arrow-right', 14)}
                  </button>`
                : ''
            }
          </div>
        </footer>
      </article>
    </div>
  `;

  container.querySelectorAll<HTMLElement>('[data-select-lesson]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.dataset.selectLesson as LabId;
      cb.onSelectLesson(id);
    });
  });

  container.querySelectorAll<HTMLElement>('[data-launch-lab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.dataset.launchLab as LabId;
      cb.onLaunchLab(id);
    });
  });

  container.querySelectorAll<HTMLElement>('[data-goto-section]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const sec = btn.dataset.gotoSection as 'labs' | 'tools' | 'resources';
      cb.onOpenSection(sec);
    });
  });
}
