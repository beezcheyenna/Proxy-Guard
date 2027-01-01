module.exports=// Run on a clean LuCI overview after dismissing the setup wizard. No Save or Apply.
async page => {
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
        const footer = [...document.querySelectorAll('#view .cbi-page-actions > button')]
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
            readable: footer.length >= 2 && footer.every(b => b.scrollWidth <= b.clientWidth)
        };
    });
    check(layout.count && layout.aligned && layout.readable && !layout.overflow, JSON.stringify(layout));
    await tab('connection');
    try {
        await select.selectOption('web');
        await page.locator('.pg-https-notice').waitFor({state:'visible'});
        await page.locator('[data-indicator="proxy-guard-draft"]').waitFor({state:'visible'});
        check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
            'Draft indicator or HTTPS target exceeds viewport');
    } finally {
        await select.selectOption(original);
    }
    return {focus, layout};
}
