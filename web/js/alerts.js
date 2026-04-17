// Alerts page

let alertsPage = 1;
let alertsPerPage = 25;
let alertsSeverityFilter = '';
let alertsAckFilter = '';

async function loadAlerts() {
    const page = document.getElementById('page-alerts');

    // Only rebuild structure if the page is empty
    if (!document.getElementById('alerts-tbody')) {
        page.innerHTML = `
            <div class="page-header">
                <h1>Alerts</h1>
                <p>Security alerts from detection engines</p>
            </div>
            <div class="table-card">
                <div class="table-header">
                    <h3>Alert Log</h3>
                    <div class="table-controls">
                        <select id="severity-filter" onchange="alertsSeverityFilter=this.value; alertsPage=1; fetchAlerts();">
                            <option value="">All Severities</option>
                            <option value="critical">Critical</option>
                            <option value="high">High</option>
                            <option value="medium">Medium</option>
                            <option value="low">Low</option>
                            <option value="info">Info</option>
                        </select>
                        <select id="ack-filter" onchange="alertsAckFilter=this.value; alertsPage=1; fetchAlerts();">
                            <option value="">All</option>
                            <option value="false">Unacknowledged</option>
                            <option value="true">Acknowledged</option>
                        </select>
                    </div>
                </div>
                <table>
                    <thead>
                        <tr>
                            <th>Time</th>
                            <th>Severity</th>
                            <th>Source</th>
                            <th>Message</th>
                            <th>Src / Dst</th>
                            <th>Action</th>
                        </tr>
                    </thead>
                    <tbody id="alerts-tbody">
                        <tr><td colspan="6" class="empty-state">Loading...</td></tr>
                    </tbody>
                </table>
                <div class="pagination" id="alerts-pagination"></div>
            </div>
        `;
    }

    fetchAlerts();
}

async function fetchAlerts() {
    let url = `/alerts?page=${alertsPage}&per_page=${alertsPerPage}`;
    if (alertsSeverityFilter) url += `&severity=${alertsSeverityFilter}`;
    if (alertsAckFilter) url += `&acknowledged=${alertsAckFilter}`;

    const data = await api(url);
    renderAlertsTable(data);
}

function renderAlertsTable(data) {
    const tbody = document.getElementById('alerts-tbody');
    if (!tbody) return;

    const alerts = data.alerts || [];

    if (alerts.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No alerts found</td></tr>';
        renderAlertsPagination(data);
        return;
    }

    tbody.innerHTML = alerts.map(alert => {
        const time = new Date(alert.timestamp).toLocaleString();
        const src = [alert.src_ip, alert.src_port].filter(Boolean).join(':');
        const dst = [alert.dst_ip, alert.dst_port].filter(Boolean).join(':');
        const ackBtn = alert.acknowledged
            ? '<span style="color:var(--text-muted)">Acked</span>'
            : `<button class="btn btn-sm btn-primary" onclick="acknowledgeAlert('${alert.id}')">Ack</button>`;

        return `
            <tr>
                <td>${time}</td>
                <td><span class="severity ${alert.severity}">${alert.severity}</span></td>
                <td>${alert.source}</td>
                <td class="alert-msg-cell" id="msg-cell-${alert.id}">
                    <span class="msg-raw">${escapeHtml(alert.msg)}</span>
                    <span class="msg-ai" style="display:none"></span>
                    <div class="msg-ai-action" style="display:none"></div>
                </td>
                <td>${src || '--'} &rarr; ${dst || '--'}</td>
                <td style="white-space:nowrap">
                    ${ackBtn}
                    <button class="btn btn-sm" id="ai-btn-${alert.id}" onclick="analyzeAlert('${alert.id}')" style="margin-left:4px" title="AI analysis">AI</button>
                </td>
            </tr>
        `;
    }).join('');

    renderAlertsPagination(data);
}

function renderAlertsPagination(data) {
    const el = document.getElementById('alerts-pagination');
    if (!el) return;

    const totalPages = Math.ceil((data.total || 0) / (data.per_page || 25));
    const page = data.page || 1;

    el.innerHTML = `
        <span>Showing ${data.alerts ? data.alerts.length : 0} of ${data.total || 0} alerts</span>
        <div class="pagination-controls">
            <button class="btn btn-sm" ${page <= 1 ? 'disabled' : ''} onclick="alertsPage=${page - 1}; fetchAlerts();">&laquo; Prev</button>
            <span style="padding: 0 8px;">Page ${page} of ${totalPages || 1}</span>
            <button class="btn btn-sm" ${page >= totalPages ? 'disabled' : ''} onclick="alertsPage=${page + 1}; fetchAlerts();">Next &raquo;</button>
        </div>
    `;
}

async function acknowledgeAlert(id) {
    await api(`/alerts/${id}/acknowledge`, { method: 'POST' });
    fetchAlerts();
}
