// Shared by the built-in profile and the INI renderer. Only the Surge path uses this file.
// https://manual.nssurge.com/policies/vless.html
import { urlsToClashProxies } from '../../utils/url-to-clash.js';

function fingerprint(value) {
    const fp = String(value || '')
        .toLowerCase()
        .replace(/^hello/, '');
    if (/^(chrome|chromium|edge|android|360|qq)/.test(fp)) return 'chromium-155';
    if (/^(safari|ios|apple)/.test(fp)) return 'apple-26';
    // The remaining uTLS presets map to Surge's default (auto).
    return fp === 'none' ? 'none' : '';
}

function xhttpParams(add, opts) {
    add('xhttp', true);
    add('xhttp-path', opts.path);
    const headers = Object.entries(opts.headers || {});
    const host = headers.find(([key]) => key.toLowerCase() === 'host');
    add('xhttp-host', opts.host || host?.[1]);
    add('xhttp-mode', opts.mode);
    add(
        'xhttp-headers',
        headers
            .filter(([key]) => key.toLowerCase() !== 'host')
            .map(([key, value]) => key + ':' + value)
            .join('|')
    );
    for (const key of ['bytes', 'key', 'header', 'placement', 'method']) {
        add('xhttp-padding-' + key, opts['x-padding-' + key]);
    }
    for (const key of [
        'session-placement',
        'session-key',
        'session-table',
        'session-length',
        'seq-placement',
        'seq-key',
        'uplink-data-placement',
        'uplink-data-key',
        'uplink-chunk-size',
        'no-grpc-header',
    ]) {
        add('xhttp-' + key, opts[key]);
    }
    add('xhttp-padding-obfs', opts['x-padding-obfs-mode']);
    add('xhttp-uplink-method', opts['uplink-http-method']);
    add('xhttp-max-each-post-bytes', opts['sc-max-each-post-bytes']);
    add('xhttp-min-posts-interval', opts['sc-min-posts-interval-ms']);
    const reuse = opts['reuse-settings'] || {};
    for (const key of [
        'max-concurrency',
        'max-connections',
        'c-max-reuse-times',
        'h-max-request-times',
        'h-max-reusable-secs',
    ]) {
        add('xhttp-xmux-' + key.replace(/^[ch]-/, ''), reuse[key]);
    }
}

// Keep the parsed endpoint and TLS flags from MiSub. Read only the extra share-link
// parameters missing in the Clash model. Never fall back to plain TCP on bad transports.
function vlessSpec(p, q = new URLSearchParams()) {
    const port = Number(p.port);
    if (
        !p.uuid ||
        !p.server ||
        /[\s,"=]/.test(p.server) ||
        !Number.isInteger(port) ||
        port < 1 ||
        port > 65535
    )
        return null;
    const net = String(p.network || 'tcp').toLowerCase();
    const raw = net === 'tcp' || net === 'raw';
    const ws = net === 'ws' || net === 'httpupgrade';
    const xhttp = net === 'xhttp' || net === 'splithttp';
    const grpc = net === 'grpc';
    if (!raw && !ws && !grpc && !xhttp) return null;
    if (raw && q.get('headerType') && q.get('headerType') !== 'none') return null;
    const reality = p['reality-opts'] || p.realityOpts;
    const pub = reality?.['public-key'];
    const security = q.get('security');
    if (security && !['none', 'tls', 'reality'].includes(security)) return null;
    if ((security === 'reality' || reality || q.get('pqv')) && !pub) return null;
    if ((ws && pub) || (grpc && !p.tls && !pub)) return null;
    const enc = p.encryption || q.get('encryption');
    const encrypted = enc && enc !== 'none';
    const flow = p.flow && p.flow !== 'none' ? p.flow : '';
    if (
        flow &&
        (!/^xtls-rprx-vision(-udp443)?$/.test(flow) ||
            grpc ||
            (!encrypted && (!raw || (!pub && !p.tls))))
    )
        return null;

    const parts = ['vless', p.server, String(port)];
    let valid = true;
    const add = (key, value) => {
        if (value == null || value === '') return;
        const s = String(value);
        // Do not let decoded URI parameters inject INI lines or extra proxy attributes.
        if (/[\r\n"\u2028\u2029]/.test(s) || /\\$/.test(s)) {
            valid = false;
            return;
        }
        parts.push(key + '=' + (/[,\s]/.test(s) ? '"' + s + '"' : s));
    };
    add('username', p.uuid);
    add('flow', flow);
    if (encrypted) add('encryption', enc);
    if (pub) {
        add('reality-public-key', pub);
        add('reality-short-id', reality['short-id']);
        add('reality-mldsa65-verify', reality['mldsa65-verify'] || q.get('pqv'));
    } else if (p.tls) {
        add('tls', true);
    }
    if (ws) {
        const upgrade = net === 'httpupgrade';
        const opts = (upgrade ? p['httpupgrade-opts'] : p['ws-opts'] || p.wsOpts) || {};
        add('ws', true);
        if (upgrade) add('ws-http-upgrade', true);
        add('ws-path', opts.path);
        const host = opts.host || opts.headers?.Host || opts.headers?.host;
        if (host) add('ws-headers', 'Host:' + host);
    } else if (grpc) {
        const opts = p['grpc-opts'] || p.grpcOpts || {};
        add('grpc', true);
        add('grpc-service-name', opts['grpc-service-name']);
        add('grpc-authority', opts['grpc-authority'] || q.get('authority'));
        if (opts['grpc-mode'] === 'multi') add('grpc-mode', 'multi');
    } else if (xhttp) {
        const opts = p['xhttp-opts'] || p.xhttpOpts || {};
        if (opts['download-settings']) return null;
        if (opts.mode && !['auto', 'packet-up', 'stream-up', 'stream-one'].includes(opts.mode))
            return null;
        xhttpParams(add, opts);
    }
    if (pub || p.tls) {
        add('sni', p.sni || p.servername);
        add('alpn', Array.isArray(p.alpn) ? p.alpn.join(',') : p.alpn);
        add(
            'client-fingerprint',
            fingerprint(p['client-fingerprint'] || q.get('client-fingerprint'))
        );
        if (!pub) {
            if (p['skip-cert-verify'] === true || p.skipCertVerify === true)
                add('skip-cert-verify', true);
            add(
                'server-cert-fingerprint-sha256',
                p['server-cert-fingerprint-sha256'] || q.get('pcs') || q.get('pinSHA256')
            );
            add('server-cert-verify-name', p['server-cert-verify-name'] || q.get('vcn'));
        }
    }
    add('underlying-proxy', p['dialer-proxy']);
    if (p.tfo) add('tfo', true);
    return valid ? parts.join(', ') : null;
}

export function surgeVlessLine(proxy, name) {
    const spec = proxy.surgeVlessSpec || vlessSpec(proxy);
    return spec ? name + ' = ' + spec : null;
}

// Validate before group expansion. A skipped proxy must not leave a dangling
// name in an INI selector. Sanitize names before applying MiSub's deduplication.
export function toSurgeProxies(urls, options = {}, supplied) {
    const result = [];
    const append = (proxy, url = '') => {
        if (!proxy) return;
        if (String(proxy.type).toLowerCase() !== 'vless') {
            result.push(proxy);
            return;
        }
        const query = url.split('#', 1)[0].split('?').slice(1).join('?');
        const spec = vlessSpec(proxy, new URLSearchParams(query));
        if (!spec) return;
        const name =
            String(proxy.name || 'Untitled')
                .replace(/,/g, ' ')
                .replace(/=/g, '-')
                .replace(/\s+/g, ' ')
                .trim() || 'Untitled';
        result.push({ ...proxy, name, surgeVlessSpec: spec });
    };
    if (Array.isArray(supplied)) {
        supplied.forEach((proxy) => append(proxy));
    } else {
        // Preserve the URL association even when MiSub filters out earlier invalid nodes.
        for (const original of urls) {
            const url = /^vless:\/\//i.test(original)
                ? original.replace(/([?&]type=)splithttp(?=&|#|$)/i, '$1xhttp')
                : original;
            const [proxy] = urlsToClashProxies([url], options);
            append(proxy, url);
        }
    }
    return result;
}
