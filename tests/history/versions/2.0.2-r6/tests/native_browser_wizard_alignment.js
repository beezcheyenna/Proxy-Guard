// Run after each wizard step is visible. The review step has no checkboxes.
async page => {
    const wizard = page.locator('.pg-setup-wizard:visible').last();
    await wizard.waitFor({state:'visible'});
    return wizard.evaluate(async root => {
        await document.fonts.ready;
        await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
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
