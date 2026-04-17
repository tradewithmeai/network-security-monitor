// Network Security Monitor - Frontend Application

const NSM = {
    ws: null,
    wsReconnectTimer: null,
    currentPage: 'dashboard',
    packetBuffer: [],
    maxPacketBuffer: 200,
    stats: {},
    _pendingRefresh: {},
};

// --- API Client ---

async function api(path, options = {}) {
    const resp = await fetch(`/api/v1${path}`, {
        headers: { 'Content-Type': 'application/json' },
        ...options,
    });
    return resp.json();
}

// --- WebSocket ---

function connectWebSocket() {
    if (NSM.ws && NSM.ws.readyState === WebSocket.OPEN) return;

    const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
    NSM.ws = new WebSocket(`${protocol}//${location.host}/ws`);

    NSM.ws.onopen = () => {
        updateWsStatus(true);
        if (NSM.wsReconnectTimer) {
            clearTimeout(NSM.wsReconnectTimer);
            NSM.wsReconnectTimer = null;
        }
    };

    NSM.ws.onclose = () => {
        updateWsStatus(false);
        scheduleReconnect();
    };

    NSM.ws.onerror = () => {
        updateWsStatus(false);
    };

    NSM.ws.onmessage = (event) => {
        try {
            const msg = JSON.parse(event.data);
            handleWsMessage(msg);
        } catch (e) {
            // ignore parse errors
        }
    };
}

function scheduleReconnect() {
    if (!NSM.wsReconnectTimer) {
        NSM.wsReconnectTimer = setTimeout(() => {
            NSM.wsReconnectTimer = null;
            connectWebSocket();
        }, 3000);
    }
}

function updateWsStatus(connected) {
    const el = document.getElementById('ws-status');
    const label = el.querySelector('.ws-label');
    if (connected) {
        el.className = 'ws-indicator connected';
        label.textContent = 'Connected';
    } else {
        el.className = 'ws-indicator disconnected';
        label.textContent = 'Disconnected';
    }
}

// Debounce helper: coalesces rapid-fire calls into one, firing at most
// once per `delay` ms.  Returns the wrapper function.
function debouncedRefresh(key, fn, delay) {
    if (NSM._pendingRefresh[key]) return;          // already scheduled
    NSM._pendingRefresh[key] = setTimeout(() => {
        delete NSM._pendingRefresh[key];
        fn();
    }, delay);
}

function handleWsMessage(msg) {
    switch (msg.type) {
        case 'packet':
            NSM.packetBuffer.unshift(msg.data);
            if (NSM.packetBuffer.length > NSM.maxPacketBuffer) {
                NSM.packetBuffer.length = NSM.maxPacketBuffer;
            }
            if (NSM.currentPage === 'traffic') {
                debouncedRefresh('traffic', renderTrafficFeed, 250);
            }
            break;
        case 'alert':
            // Dashboard: prepend alert directly from WS data (no API call)
            if (NSM.currentPage === 'dashboard') {
                pushRecentAlert(msg.data);
            }
            if (NSM.currentPage === 'alerts') {
                debouncedRefresh('alerts', fetchAlerts, 2000);
            }
            break;
        case 'stats':
            // Stats: update text values in place (no DOM rebuild)
            NSM.stats = msg.data;
            if (typeof Education === 'undefined' || Education.isPageUnlocked('alerts')) {
                updateAlertBadge(msg.data.unacknowledged_alerts || 0);
            }
            if (NSM.currentPage === 'dashboard') {
                updateDashboardStats(msg.data);
            }
            break;
    }
}

function updateAlertBadge(count) {
    const badge = document.getElementById('alert-badge');
    if (count > 0) {
        badge.textContent = count > 99 ? '99+' : count;
        badge.classList.remove('hidden');
    } else {
        badge.classList.add('hidden');
    }
}

// --- Router ---

function navigateTo(page) {
    // Education layer: block navigation to locked pages
    if (typeof Education !== 'undefined' && !Education.isPageUnlocked(page)) {
        Education.showLockedMessage(page);
        return;
    }

    NSM.currentPage = page;

    document.querySelectorAll('.nav-link').forEach(link => {
        link.classList.toggle('active', link.dataset.page === page);
    });

    document.querySelectorAll('.page').forEach(p => {
        p.classList.toggle('hidden', p.id !== `page-${page}`);
    });

    switch (page) {
        case 'dashboard': loadDashboard(); break;
        case 'alerts': loadAlerts(); break;
        case 'traffic': renderTrafficPage(); break;
        case 'connections': loadConnections(); break;
        case 'devices': loadDevices(); break;
        case 'dns': loadDns(); break;
        case 'security': loadSecurity(); break;
        case 'rules': loadRules(); break;
    }
}

function initRouter() {
    window.addEventListener('hashchange', () => {
        const hash = location.hash.slice(2) || 'dashboard';
        navigateTo(hash);
    });

    document.querySelectorAll('.nav-link').forEach(link => {
        link.addEventListener('click', (e) => {
            // Let hash change handle navigation
        });
    });

    const initial = location.hash.slice(2) || 'dashboard';
    navigateTo(initial);
}

// --- Traffic Page ---

function renderTrafficPage() {
    const page = document.getElementById('page-traffic');
    page.innerHTML = `
        <div class="page-header">
            <h1>Live Traffic</h1>
            <p>Real-time packet feed from the network tap</p>
        </div>
        <div class="table-card">
            <div class="table-header">
                <h3>Packet Feed</h3>
                <div class="table-controls">
                    <button class="btn btn-sm" onclick="NSM.packetBuffer=[]; renderTrafficFeed();">Clear</button>
                </div>
            </div>
            <div class="packet-feed" id="packet-feed">
                <div class="packet-row" style="font-weight:600; color:var(--text-muted);">
                    <span>Time</span>
                    <span>Protocol</span>
                    <span>Source</span>
                    <span>Destination</span>
                    <span>Info</span>
                </div>
            </div>
        </div>
    `;
    renderTrafficFeed();
}

function renderTrafficFeed() {
    const feed = document.getElementById('packet-feed');
    if (!feed) return;

    const header = feed.querySelector('.packet-row');
    let html = header ? header.outerHTML : '';

    for (const pkt of NSM.packetBuffer.slice(0, 100)) {
        const time = pkt.timestamp ? new Date(pkt.timestamp).toLocaleTimeString() : '';
        const proto = (pkt.protocol || 'other').toLowerCase();
        const srcIp = pkt.src_ip || '?';
        const srcPort = pkt.src_port ? `:${pkt.src_port}` : '';
        const dstIp = pkt.dst_ip || '?';
        const dstPort = pkt.dst_port ? `:${pkt.dst_port}` : '';
        const len = pkt.total_len || 0;

        html += `
            <div class="packet-row">
                <span>${time}</span>
                <span><span class="proto-badge ${proto}">${proto.toUpperCase()}</span></span>
                <span>${srcIp}${srcPort}</span>
                <span>${dstIp}${dstPort}</span>
                <span>${len} bytes</span>
            </div>
        `;
    }

    if (NSM.packetBuffer.length === 0) {
        html += '<div class="empty-state">Waiting for packets...</div>';
    }

    feed.innerHTML = html;
}

// --- Rules Page ---

async function loadRules() {
    const page = document.getElementById('page-rules');
    page.innerHTML = `
        <div class="page-header">
            <h1>Detection Rules</h1>
            <p>Loaded Suricata-format detection rules</p>
        </div>
        <div class="table-card">
            <div class="table-header">
                <h3>Rules</h3>
            </div>
            <div class="rules-list" id="rules-list">
                <div class="empty-state">Loading...</div>
            </div>
        </div>
    `;

    const data = await api('/rules');
    const list = document.getElementById('rules-list');

    if (!data.rules || data.rules.length === 0) {
        list.innerHTML = '<div class="empty-state">No rules loaded</div>';
        return;
    }

    list.innerHTML = data.rules.map(rule => `
        <div class="rule-item">
            <div>
                <div class="rule-msg">${escapeHtml(rule.msg)}</div>
            </div>
            <div class="rule-meta">
                <span>SID: ${rule.sid}</span>
                <span class="proto-badge ${rule.protocol}">${rule.protocol.toUpperCase()}</span>
                ${rule.classtype ? `<span>${rule.classtype}</span>` : ''}
                ${rule.priority ? `<span>P${rule.priority}</span>` : ''}
            </div>
        </div>
    `).join('');
}

// --- AI Alert Analysis ---

async function analyzeAlert(id) {
    const btn = document.getElementById(`ai-btn-${id}`);
    const cell = document.getElementById(`msg-cell-${id}`);
    if (!btn || !cell) return;

    btn.disabled = true;
    btn.textContent = '...';

    try {
        const data = await api(`/alerts/${id}/analyze`, { method: 'POST' });
        if (data.error) {
            btn.textContent = 'AI';
            btn.disabled = false;
            btn.title = data.error;
            return;
        }
        const analysis = data.analysis;
        showAlertAnalysis(id, analysis, cell, btn);
    } catch (e) {
        btn.textContent = 'AI';
        btn.disabled = false;
    }
}

function showAlertAnalysis(id, analysis, cell, btn) {
    const aiSpan = cell.querySelector('.msg-ai');
    const actionDiv = cell.querySelector('.msg-ai-action');

    aiSpan.textContent = analysis.description || '';
    aiSpan.style.display = 'inline';
    cell.querySelector('.msg-raw').style.display = 'none';

    if (analysis.requires_attention && analysis.suggested_action) {
        actionDiv.innerHTML = `<span style="color:var(--severity-high);font-weight:600">&#9888; ${escapeHtml(analysis.suggested_action)}</span>`;
        actionDiv.style.display = 'block';
    }

    btn.textContent = 'RAW';
    btn.disabled = false;
    btn.onclick = () => toggleAlertView(id);
}

function toggleAlertView(id) {
    const cell = document.getElementById(`msg-cell-${id}`);
    const btn = document.getElementById(`ai-btn-${id}`);
    if (!cell) return;

    const rawSpan = cell.querySelector('.msg-raw');
    const aiSpan = cell.querySelector('.msg-ai');
    const actionDiv = cell.querySelector('.msg-ai-action');
    const showingAi = aiSpan.style.display !== 'none';

    if (showingAi) {
        rawSpan.style.display = 'inline';
        aiSpan.style.display = 'none';
        if (actionDiv) actionDiv.style.display = 'none';
        btn.textContent = 'AI';
        btn.onclick = () => analyzeAlert(id);
    } else {
        rawSpan.style.display = 'none';
        aiSpan.style.display = 'inline';
        if (actionDiv && actionDiv.innerHTML) actionDiv.style.display = 'block';
        btn.textContent = 'RAW';
        btn.onclick = () => toggleAlertView(id);
    }
}

// --- Utilities ---

function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
}

function formatUptime(seconds) {
    const d = Math.floor(seconds / 86400);
    const h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    if (d > 0) return `${d}d ${h}h ${m}m`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m`;
}

function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

function formatNumber(n) {
    return n.toLocaleString();
}

function timeAgo(dateStr) {
    const secs = Math.floor((Date.now() - new Date(dateStr).getTime()) / 1000);
    if (secs < 60) return `${secs}s ago`;
    if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
    if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`;
    return `${Math.floor(secs / 86400)}d ago`;
}

// --- Init ---

document.addEventListener('DOMContentLoaded', () => {
    if (typeof Education !== 'undefined') Education.init();
    initRouter();
    connectWebSocket();
});
