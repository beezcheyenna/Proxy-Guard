// Run after each wizard step is visible. The review step has no checkboxes.
module.exports = async (page, ROW = {}) => {
 const {origin, output} = require('./fixture.js')(page, ROW);
    const wizard = page.locator('.pg-setup-wizard:visible').last();
    await wizard.waitFor({state:'visible'});
    return wizard.evaluate(async root => {
        await document.fonts.ready;
        await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
        const visible = el => el.getClientRects().length > 0;
        for (const row of root.querySelectorAll('.pg-setup-toggle,.pg-setup-field,.pg-setup-review tr')) {
            if (!visible(row)) continue;
            const cell = row.querySelector('th') || row;
            const style = getComputedStyle(cell);
            if (style.borderTopWidth !== '1px' || style.borderTopStyle !== 'solid' ||
                parseFloat(style.paddingTop) < 7 || parseFloat(style.paddingBottom) < 7)
                throw new Error('Missing wizard separator or spacing at ' + innerWidth + 'px');
            const note = row.querySelector('.cbi-value-description');
            if (note && visible(note)) {
                const edge = style.direction === 'rtl' ? 'right' : 'left';
                const text = row.querySelector('label > span').getBoundingClientRect();
                if (Math.abs(note.getBoundingClientRect()[edge] - text[edge]) > 1)
                    throw new Error('Wizard help is outside the label column at ' + innerWidth + 'px');
            }
        }
        for (const button of root.querySelectorAll('.pg-setup-footer button')) {
            const style = getComputedStyle(button);
            if (!['inline-flex', 'flex'].includes(style.display) ||
                style.alignItems !== 'center' || style.justifyContent !== 'center' ||
                button.scrollWidth > button.clientWidth + 1 || button.scrollHeight > button.clientHeight + 1)
                throw new Error('Wizard button text misaligned at ' + innerWidth + 'px');
        }
        const boxes = [...root.querySelectorAll('input[type="checkbox"]')];
        if (!boxes.length && !root.querySelector('.pg-setup-review'))
            throw new Error('Expected checkboxes in the setup wizard');
        return boxes.map(input => {
            const {id, checked, disabled} = input;
            const span = input.nextElementSibling;
            if (!span?.matches('span') || !span.textContent.trim())
                throw new Error('Missing wizard label for ' + id);
            const box = input.getBoundingClientRect();
            const label = span.getBoundingClientRect();
            if (!box.width || !box.height || !label.width || !label.height)
                throw new Error('Empty wizard checkbox or label for ' + id);
            const deltaY = box.top + box.height / 2 - (label.top + label.height / 2);
            const measurement = {id, checked, disabled, deltaY};
            if (Math.abs(deltaY) > 1)
                throw new Error('Wizard checkbox misaligned at ' + innerWidth + 'px ' + JSON.stringify(measurement));
            return measurement;
        });
    });
}
