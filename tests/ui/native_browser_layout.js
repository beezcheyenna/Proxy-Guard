// Run on a clean LuCI overview after dismissing the setup wizard. No Save or Apply.
module.exports = async (page, ROW = {}) => {
 const {origin, output} = require('./fixture.js')(page, ROW);
    const select = page.locator('#cbi-proxy_guard-main-check_mode select');
    const dns = page.locator('#cbi-proxy_guard-main-dns_ports .add-item input');
    const tab = name => page.locator('.cbi-tabmenu li[data-tab="' + name + '"] a').click();
    const check = (value, message) => { if (!value) throw new Error(message); };
    const original = await select.inputValue();
    check(original === 'public', 'Expected the initial official check mode');
    await tab('scope');
    await dns.click();
    await page.keyboard.press('Tab');
    const focus = await page.evaluate(() => {
        const node = document.activeElement;
        const panel = node.closest('[data-tab-title]');
        return {
            target: node.id || node.className,
            visible: node !== document.body && node.getClientRects().length > 0 &&
                getComputedStyle(node).visibility === 'visible' &&
                (!panel || panel.dataset.tabActive === 'true')
        };
    });
    check(focus.visible, 'Tab reached an inactive control: ' + focus.target);
    await page.keyboard.press('ArrowDown');
    check(await select.inputValue() === original, 'Arrow key changed the hidden check mode');
    await page.keyboard.press('Shift+Tab');
    check(await dns.evaluate(node => node === document.activeElement), 'Reverse focus missed DNS input');
    const layout = await page.evaluate(() => {
        const scope = document.querySelector('[data-tab-title][data-tab="scope"]');
        const buttons = [...scope.querySelectorAll('.add-item .cbi-button-add')].filter(b => b.offsetWidth);
        const footer = [...document.querySelectorAll('#view .cbi-page-actions > .cbi-button')]
            .filter(b => b.offsetWidth);
        return {
            count: buttons.length,
            overflow: document.documentElement.scrollWidth - innerWidth,
            aligned: buttons.every(b => {
                const box = b.getBoundingClientRect();
                const input = b.previousElementSibling.getBoundingClientRect();
                return box.left >= 0 && box.right <= innerWidth && b.scrollWidth <= b.clientWidth &&
                    Math.abs(box.top - input.top) < 1 && Math.abs(box.bottom - input.bottom) < 1;
            }),
            readable: footer.length >= 2 && footer.every(b => b.scrollWidth <= b.clientWidth + 1),
            level: footer.every(a => footer.every(b =>
                Math.abs(a.getBoundingClientRect().top - b.getBoundingClientRect().top) >= 12 ||
                Math.abs(a.getBoundingClientRect().height - b.getBoundingClientRect().height) <= 1))
        };
    });
    check(layout.count && layout.aligned && layout.readable && layout.level && !layout.overflow, JSON.stringify(layout));
    // Check the entire toolbar before a click or scrollIntoView can hide clipping.
    const viewport = page.viewportSize();
    const toolbar = page.locator('#pg-tools .pg-tools-row');
    try {
        for (const width of [320, 360, 390, 600, 601, 640, 720, 760, 768, 775, 780, 800, 820, 1440, 1024]) {
            await page.setViewportSize({width, height: 1024});
            const result = await toolbar.evaluate(async row => {
                await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
                const bounds = row.getBoundingClientRect();
                const buttons = [...row.querySelectorAll('.cbi-button')];
                const menu = document.querySelector('.pg-guard .cbi-tabmenu');
                const tabs = [...menu.querySelectorAll('li[data-tab] > a')];
                // Argon scrolls the tab strip horizontally. Bootstrap wraps to another line.
                const scrollable = menu.scrollWidth > menu.clientWidth &&
                    ['auto', 'scroll'].includes(getComputedStyle(menu).overflowX);
                const left = menu.scrollLeft;
                const reachableTabs = tabs.filter(a => {
                    if (scrollable)
                        a.scrollIntoView({behavior: 'instant', block: 'nearest', inline: 'nearest'});
                    const area = menu.getBoundingClientRect();
                    const r = a.getBoundingClientRect();
                    return r.width && r.height && getComputedStyle(a).visibility === 'visible' &&
                        r.left >= Math.max(0, area.left) - 1 &&
                        r.right <= Math.min(innerWidth, area.right) + 1 &&
                        r.top >= area.top - 1 && r.bottom <= area.bottom + 1;
                }).length;
                menu.scrollLeft = left;
                const boxes = buttons.map(b => b.getBoundingClientRect());
                const panel = document.getElementById('proxy-guard-status');
                const statusRows = [...panel.querySelectorAll('.pg-status-row')];
                const flat = [panel.previousElementSibling, panel].every(el => {
                    const style = getComputedStyle(el);
                    return style.boxShadow === 'none' && style.textShadow === 'none' &&
                        style.backgroundImage === 'none' && style.borderLeftWidth === style.borderRightWidth &&
                        style.borderLeftColor === style.borderRightColor && parseFloat(style.borderLeftWidth) <= 1;
                });
                return {
                    count: buttons.length,
                    aligned: boxes.every(a => boxes.every(b =>
                        Math.abs(a.top - b.top) >= 1 || Math.abs(a.height - b.height) < 1)),
                    compact: getComputedStyle(row).display === 'flex' &&
                        getComputedStyle(row).flexWrap === 'wrap',
                    reachableTabs,
                    flat,
                    solid: getComputedStyle(panel).backgroundColor !== 'rgba(0, 0, 0, 0)',
                    distinctTitle: panel.previousElementSibling.tagName === 'H2' &&
                        panel.previousElementSibling.getBoundingClientRect().bottom <= panel.getBoundingClientRect().top,
                    singleList: statusRows.length > 0 && statusRows.every((el, index) => {
                        const style = getComputedStyle(el);
                        return style.borderTopWidth === '1px' && style.borderTopStyle === 'solid' && (!index ||
                            el.getBoundingClientRect().top >= statusRows[index - 1].getBoundingClientRect().bottom);
                    }),
                    clippedStatus: [...panel.querySelectorAll('strong,span,small')].some(el =>
                        !el.offsetHeight || el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1),
                    pageOverflow: document.documentElement.scrollWidth - innerWidth,
                    overflow: row.scrollWidth - row.clientWidth,
                    clipped: buttons.filter(button => {
                        const r = button.getBoundingClientRect();
                        return !r.width || !r.height || r.left < Math.max(0, bounds.left) - 0.5 ||
                            r.right > Math.min(innerWidth, bounds.right) + 0.5 ||
                            button.scrollWidth > button.clientWidth || button.scrollHeight > button.clientHeight + 1;
                    }).map(button => button.textContent)
                };
            });
            check(result.count === 7 && !result.overflow && !result.clipped.length &&
                result.aligned && result.compact && result.reachableTabs === 7 && !result.pageOverflow,
                'Toolbar or tabs at ' + width + 'px: ' + JSON.stringify(result));
            check(result.flat && result.solid && result.distinctTitle && result.singleList && !result.clippedStatus,
                'Status layout at ' + width + 'px: ' + JSON.stringify(result));
            if (width === 390 || width === 1024) {
                const rows = await page.locator('[data-tab-title][data-tab="scope"] .add-item:visible')
                    .evaluateAll(nodes => nodes.map(n => [n.offsetWidth, n.offsetHeight]));
                await tab('general');
                const modeSelect = page.locator('#cbi-proxy_guard-main-mode select');
                await modeSelect.waitFor({state:'visible'});
                const mode = await modeSelect.boundingBox();
                const port = await page.locator('#cbi-proxy_guard-main-socks_port input.cbi-input-text').boundingBox();
                check(mode && port && rows.length && rows.every(([w, h]) => [mode, port].every(
                    box => Math.abs(box.width - w) < 1 && Math.abs(box.height - h) < 1)),
                    'Field sizes at ' + width + 'px: ' + JSON.stringify({mode, port, rows}));
                await tab('scope');
                await dns.waitFor({state:'visible'});
            }
        }
        // At 1024px the two-column grid must not squeeze nested fields into the label column.
        await tab('api');
        const api = page.locator('#cbi-proxy_guard-main-api_enabled input[type=checkbox]');
        const enabled = await api.isChecked();
        const advanced = page.locator('#pg-api-advanced');
        try {
            await api.check();
            await advanced.locator('summary').click();
            const widths = await advanced.evaluate(details => {
                const normal = document.querySelector('#cbi-proxy_guard-main-api_default_seconds input.cbi-input-text');
                const fields = details.querySelectorAll('input.cbi-input-text');
                return [normal, ...fields].map(el => el.getBoundingClientRect().width);
            });
            check(widths.length === 3 && widths[0] > 0 && widths.every(w => Math.abs(w - widths[0]) < 1),
                'API duration and diagnostic input widths: ' + JSON.stringify(widths));
        } finally {
            await advanced.evaluate(details => { details.open = false; });
            await api.setChecked(enabled);
        }
    } finally {
        await page.setViewportSize(viewport);
    }
    await tab('connection');
    const checkNotice = async official => {
        const note = page.locator('.pg-https-notice');
        check(await page.locator('.pg-heartbeat-notice').count() === 0, 'Unexpected official HTTPS notice');
        if (official) {
            await note.waitFor({state:'hidden'});
            await page.locator('#cbi-proxy_guard-main-public_hb_interval').waitFor({state:'visible'});
            return;
        }
        await note.waitFor({state:'visible'});
        const placement = await note.evaluate(el => {
            const method = document.querySelector('#cbi-proxy_guard-main-check_mode');
            const heading = [...document.querySelectorAll('.pg-detection-heading')].find(h => h.offsetWidth);
            const box = el.getBoundingClientRect();
            const row = el.closest('.cbi-value');
            const css = getComputedStyle(row);
            const available = row.clientWidth - parseFloat(css.paddingLeft) - parseFloat(css.paddingRight);
            return heading && !method.contains(el) && !heading.closest('.cbi-value')?.contains(el) &&
                Math.abs(box.width - available) <= 1 &&
                box.top >= method.getBoundingClientRect().bottom - 1 &&
                box.bottom <= heading.getBoundingClientRect().top + 1 &&
                el.scrollWidth <= el.clientWidth + 1;
        });
        check(placement, 'HTTPS notice must span the row between the method selector and the settings heading');
    };
    await checkNotice(true);
    try {
        await select.selectOption('web');
        await checkNotice(false);
        await page.locator('[data-indicator="proxy-guard-draft"]').waitFor({state:'visible'});
        check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
            'Draft indicator or HTTPS target exceeds viewport');
        if (viewport.width < 768) {
            await page.setViewportSize({width:1024, height:1024});
            await checkNotice(false);
        }
        await page.setViewportSize({width:320, height:1024});
        const targets = page.locator('#cbi-proxy_guard-main-targets .cbi-dynlist');
        const readTargets = () => targets.evaluate(async list => {
            await document.fonts.ready;
            return [...list.querySelectorAll('.item')].map(item => {
                const label = item.querySelector(':scope > span');
                const value = item.querySelector('input[type=hidden]').value;
                const suffix = label.querySelector('.pg-target-status');
                if (label.textContent !== value || suffix?.textContent !== '|204')
                    throw new Error('HTTPS target label or status changed: ' + value);
                const range = document.createRange();
                range.selectNodeContents(suffix);
                const rects = range.getClientRects();
                if (rects.length !== 1 || !rects[0].width || !rects[0].height)
                    throw new Error('HTTPS status wrapped or hidden at 320px: ' + value);
                return value;
            });
        });
        const before = await readTargets();
        check(before.length === 2, 'Expected two default HTTPS targets');
        const sample = 'https://example.invalid/' + 'long'.repeat(14) + '|204';
        const added = targets.locator('.item').filter({hasText:sample});
        try {
            await targets.locator('.add-item input').fill(sample);
            await targets.locator('.add-item .cbi-button-add').click();
            await added.waitFor({state:'visible'});
            const after = await readTargets();
            check(after.length === 3 && after.includes(sample), 'HTTPS target was not added intact');
        } finally {
            if (await added.count()) {
                const box = await added.boundingBox();
                await added.click({position:{x:box.width - 20, y:box.height / 2}});
                await added.waitFor({state:'detached'});
            }
        }
        check(JSON.stringify(await readTargets()) === JSON.stringify(before), 'Default HTTPS targets changed');
    } finally {
        await page.setViewportSize(viewport);
        await select.selectOption(original);
    }
    await checkNotice(true);
    return {focus, layout};
}
