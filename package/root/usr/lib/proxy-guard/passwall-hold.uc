// Decision helpers for preserving the verified PassWall split during a
// configuration-unchanged outage hold when the direct-only option is on.

export function identity_config(id) {
    if (!id) return null;
    let a=split(id,':');
    return length(a)>=6 ? join(':',slice(a,0,6)) : null;
};

export function can_preserve(enabled, old, epoch, family, control, scope_change, known, current) {
    let old_scope=old && old.guard_scope!=null ? old.guard_scope : old && old.scope_change;
    if (!enabled || !old || old.epoch!=epoch || old.family!=family ||
        old.control!=control || old_scope!=scope_change) return false;
    return !!(known && current && known==current && (!old.closed || old.preserved===true));
};
