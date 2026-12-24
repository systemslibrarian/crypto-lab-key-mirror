/**
 * The exhibit strip under the hero is a jump menu: one in-page link per exhibit,
 * each to that exhibit's heading. This marks the link of the exhibit being read
 * with aria-current="true": the exhibit whose heading most recently passed a line
 * just under the sticky top bar, where a strip link lands it (scroll-margin-top in
 * styles.css). Mounted after the exhibits, because their headings are the targets.
 */
export function mountExhibitStrip(root: ParentNode = document): void {
  const links = Array.from(root.querySelectorAll<HTMLAnchorElement>('.exhibit-strip a.exhibit-strip-item[href^="#"]'));
  if (links.length === 0) return;

  const update = (): void => {
    const padding = Number.parseFloat(getComputedStyle(document.documentElement).scrollPaddingTop) || 0;
    let current: HTMLAnchorElement | null = null;
    for (const link of links) {
      const target = document.getElementById(link.hash.slice(1));
      if (!target) continue;
      const margin = Number.parseFloat(getComputedStyle(target).scrollMarginTop) || 0;
      // Allow a few pixels for a heading that has just landed after a jump.
      if (target.getBoundingClientRect().top <= padding + margin + 8) current = link;
    }
    for (const link of links) {
      if (link === current) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    }
  };

  // Browsers fire scroll at most once per frame, so update needs no throttle.
  window.addEventListener('scroll', update, { passive: true });
  window.addEventListener('resize', update);
  window.addEventListener('hashchange', update);
  update();
}
