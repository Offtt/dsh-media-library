/**
 * dsh-media-library — browser half.
 * Registers one global panel in the left sidebar (`sidebar.panellist`, id
 * `media-library`) and its page in the keyed `main` slot. The page is served
 * by the Host half under `/media-library/api/ui` and talks to the same-origin
 * Host endpoints for automatic source lookup, source checks and persistence.
 */
window.__ModuleLoader__.load({
  id: 'dsh-media-library',
  factory(require) {
    const React = require('react')
    const h = React.createElement

    const NS = 'media.library'
    const PANEL_ID = 'media-library'

    const ZH = { panel: '影视库' }
    const EN = { panel: 'Media Library' }

    function PanelIcon(props) {
      const size = props.size || 20
      return h('svg', {
        width: size, height: size, viewBox: '0 0 24 24', fill: 'none',
        style: { display: 'block', flex: 'none' }, 'aria-hidden': 'true',
      },
      h('path', {
        d: 'M5.5 3.5h13a1.5 1.5 0 0 1 1.5 1.5v15.4l-8-4.7-8 4.7V5a1.5 1.5 0 0 1 1.5-1.5Z',
        stroke: 'currentColor', strokeWidth: 1.5, strokeLinejoin: 'round',
      }),
      h('circle', { cx: 9.5, cy: 9.5, r: 1.1, fill: 'currentColor' }),
      h('circle', { cx: 14.5, cy: 9.5, r: 1.1, fill: 'currentColor' }),
      h('path', { d: 'm10.8 12.2 4 2.4-4 2.4v-4.8Z', fill: 'currentColor' }),
      )
    }

    function LibraryPage() {
      return h('iframe', {
        src: '/media-library/api/ui',
        title: '我的影视库',
        style: { display: 'block', width: '100%', height: '100%', border: 'none', background: 'transparent' },
      })
    }

    return {
      inject: ['slots', 'locale'],
      apply(ctx) {
        ctx.effect(() => {
          const disposers = []
          disposers.push(ctx.locale.register(NS, 'zh', ZH))
          disposers.push(ctx.locale.register(NS, 'en', EN))
          const t = ctx.locale.bind(NS)
          disposers.push(ctx.slots.inject('sidebar.panellist', () => ctx.slots.register({
            name: 'sidebar.panellist',
            id: PANEL_ID,
            order: 21,
            locale: NS,
            label: () => t('panel'),
          }, PanelIcon)))
          disposers.push(ctx.slots.inject('main', () => ctx.slots.register({
            name: 'main',
            key: PANEL_ID,
            locale: NS,
          }, LibraryPage)))
          return () => disposers.forEach(d => { try { d() } catch {} })
        }, 'dsh-media-library: panel and page')
      },
    }
  },
})
