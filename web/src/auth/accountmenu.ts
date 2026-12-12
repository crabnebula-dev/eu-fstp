// Shared by the two signed-in shells. Native disclosures support keyboard activation.
import { del, get, ok, record } from './api.js';
import { h } from './dom.js';
import { isHex } from './encoding.js';
import { navIcon } from './icons.js';
import { t } from './labels.js';

export function accountMenu(nav: HTMLElement): HTMLElement[] {
  const status = h('p', { role: 'status' });
  const logout = h('button', { type: 'button', 'data-signout': '' }, [...navIcon('signout'), t('account.session.signout')]);
  logout.addEventListener('click', async () => {
    logout.setAttribute('disabled', '');
    try {
      const response = await get('/auth/sessions');
      if (response.status === 401) { location.assign('/auth/login'); return; }
      const sessions = record(response.body)?.['sessions'];
      const current = Array.isArray(sessions) ? sessions.map(record).find((s) => s?.['current'] === true) : null;
      const id = current?.['id'];
      if (ok(response) && isHex(id, 16, 16)) {
        const ended = await del('/auth/sessions/' + id);
        if (ok(ended) || ended.status === 401) { location.assign('/auth/login'); return; }
      }
    } finally {
      status.textContent = t('shell.signout_retry');
      logout.removeAttribute('disabled');
    }
  });
  const help = h('details', { class: 'header-popover' }, [
    h('summary', {}, [t('shell.help')]), h('div', { class: 'header-panel' }, [
      h('p', {}, [t('shell.help_text')]),
      h('a', { href: '/legal/accessibility' }, [t('shell.accessibility')]),
    ]),
  ]);
  const user = h('details', { class: 'header-popover' }, [
    h('summary', { 'data-user-menu': '' }, [t('shell.tools_heading')]),
    h('div', { class: 'header-panel' }, [nav, h('ul', { class: 'header-signout' }, [h('li', {}, [logout])]), status]),
  ]);
  for (const [one, other] of [[help, user], [user, help]] as const) {
    one.addEventListener('toggle', () => { if (one.hasAttribute('open')) other.removeAttribute('open'); });
    one.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') { one.removeAttribute('open'); one.querySelector('summary')?.focus(); }
    });
  }
  return [help, user];
}
