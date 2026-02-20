// Security page - protocol events + security summary

let secPage = 1;
let secPerPage = 50;
let secEventTypeFilter = '';

async function loadSecurity() {
    const page = document.getElementById('page-security');

    if (!document.getElementById('security-tbody')) {
        page.innerHTML = `
            <div class="page-header">
                <h1>Protocol Security</h1>
                <p>Insecure protocol detection and security events</p>
            </div>
            <div class="stats-grid" id="security-stats">
                <div class="stat-card">
                    <div class="label">Affected Devices</div>
                    <div class="value high" id="sec-devices">--</div>
                </div>
                <div class="stat-card">
                    <div class="label">DNS Leaks</div>
                    <div class="value medium" id="sec-dns-leaks">--</div>
                </div>
            </div>
            <div class="table-card" style="margin-bottom:24px;">
                <div class="table-header">
                    <h3>Events by Type</h3>
                </div>
                <div id="sec-by-type" style="padding:16px;">
                    <div class="empty-state">Loading...</div>
                </div>
            </div>
            <div class="table-card">
                <div class="table-header">
                    <h3>Protocol Events</h3>
                    <div class="table-controls">
                        <select id="sec-type-filter" onchange="secEventTypeFilter=this.value;secPage=1;fetchSecurityEvents();">
                            <option value="">All Types</option>
                            <option value="http_cleartext">HTTP Cleartext</option>
                            <option value="ftp_detected">FTP</option>
                            <option value="telnet_detected">Telnet</option>
                            <option value="smtp_cleartext">SMTP Cleartext</option>
                            <option value="tls_old_version">Old TLS</option>
                        </select>
                    </div>
                </div>
                <table>
                    <thead>
                        <tr>
                            <th>Time</th>
                            <th>Device</th>
                            <th>Destination</th>
                            <th>Protocol</th>
                            <th>Event</th>
                            <th>Severity</th>
                            <th>Detail</th>
                        </tr>
                    </thead>
                    <tbody id="security-tbody">
                        <tr><td colspan="7" class="empty-state">Loading...</td></tr>
                    </tbody>
                </table>
                <div class="pagination" id="security-pagination"></div>
            </div>
        `;
    }

    const summaryData = await api('/security/summary?hours=24');
    updateSecuritySummary(summaryData.security || {});
    fetchSecurityEvents();
}

function updateSecuritySummary(sec) {
    const el = (id) => document.getElementById(id);
    if (el('sec-devices')) el('sec-devices').textContent = sec.affected_devices || 0;
    if (el('sec-dns-leaks')) el('sec-dns-leaks').textContent = formatNumber(sec.dns_leaks || 0);

    const byTypeEl = document.getElementById('sec-by-type');
    if (byTypeEl && sec.protocol_events_by_type) {
        const entries = Object.entries(sec.protocol_events_by_type).sort((a, b) => b[1] - a[1]);
        if (entries.length === 0) {
            byTypeEl.innerHTML = '<div class="empty-state">No protocol events detected</div>';
        } else {
            const max = entries[0][1];
            byTypeEl.innerHTML = entries.map(([type, count]) => `
                <div class="bar-item">
                    <div class="bar-label">${escapeHtml(type.replace(/_/g, ' '))}</div>
                    <div class="bar-track"><div class="bar-fill danger" style="width:${(count/max*100).toFixed(1)}%"></div></div>
                    <div class="bar-count">${formatNumber(count)}</div>
                </div>
            `).join('');
        }
    }
}

async function fetchSecurityEvents() {
    let url = `/security/protocols?page=${secPage}&per_page=${secPerPage}&hours=24`;
    if (secEventTypeFilter) url += `&event_type=${encodeURIComponent(secEventTypeFilter)}`;

    const data = await api(url);
    renderSecurityTable(data);
}

function renderSecurityTable(data) {
    const tbody = document.getElementById('security-tbody');
    if (!tbody) return;

    const events = data.events || [];

    if (events.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No protocol events found</td></tr>';
        renderSecurityPagination(data);
        return;
    }

    tbody.innerHTML = events.map(e => {
        const time = new Date(e.timestamp).toLocaleTimeString();
        const dst = [e.dst_ip, e.dst_port].filter(Boolean).join(':');
        const sevClass = e.severity || 'medium';
        let detail = '--';
        if (e.detail) {
            try {
                const d = JSON.parse(e.detail);
                detail = Object.entries(d).map(([k, v]) => `${k}: ${v}`).join(', ');
            } catch (_) {
                detail = escapeHtml(e.detail);
            }
        }
        return `
            <tr>
                <td>${time}</td>
                <td>${e.device_ip || e.device_mac || '--'}</td>
                <td>${dst || '--'}</td>
                <td>${e.protocol || '--'}</td>
                <td>${escapeHtml(e.event_type.replace(/_/g, ' '))}</td>
                <td><span class="severity ${sevClass}">${sevClass}</span></td>
                <td title="${escapeHtml(detail)}">${detail.length > 60 ? detail.slice(0, 58) + '..' : detail}</td>
            </tr>
        `;
    }).join('');

    renderSecurityPagination(data);
}

function renderSecurityPagination(data) {
    const el = document.getElementById('security-pagination');
    if (!el) return;

    const totalPages = Math.ceil((data.total || 0) / (data.per_page || 50));
    const pg = data.page || 1;

    el.innerHTML = `
        <span>Showing ${data.events ? data.events.length : 0} of ${data.total || 0} events</span>
        <div class="pagination-controls">
            <button class="btn btn-sm" ${pg <= 1 ? 'disabled' : ''} onclick="secPage=${pg - 1}; fetchSecurityEvents();">&laquo; Prev</button>
            <span style="padding: 0 8px;">Page ${pg} of ${totalPages || 1}</span>
            <button class="btn btn-sm" ${pg >= totalPages ? 'disabled' : ''} onclick="secPage=${pg + 1}; fetchSecurityEvents();">Next &raquo;</button>
        </div>
    `;
}
