// Native callbacks require a page already in the isolated LuCI session.
module.exports = (page, row) => {
    const target = process.env.PG_LUCI_ORIGIN;
    if (process.env.PG_VM_HOST !== 'disconnected' || !target)
        throw new Error('Only for an isolated browser and a disposable LuCI guest');
    const url = new URL(target);
    if (!['http:', 'https:'].includes(url.protocol) || target !== url.origin ||
        new URL(page.url()).origin !== target)
        throw new Error('Expected the authenticated lab origin without a path');
    for (const field of ['prefix', 'lang'])
        if (row[field] && !/^[A-Za-z0-9_-]+$/.test(row[field]))
            throw new Error('Invalid screenshot name');
    return {origin: target, output: process.env.PG_SCREENSHOTS || '.'};
};
