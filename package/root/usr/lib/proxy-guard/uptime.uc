// CLOCK_BOOTTIME includes suspended time, as does /proc/uptime.
const native = require('proxy_guard_observe');

export function uptime_ms() {
    let value=native.uptime_ms();
    if (value==null) die('Cannot read system uptime');
    return value;
};

export function uptime_seconds() {
    return int(uptime_ms()/1000);
};
