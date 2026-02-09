// Dashboard page

let trafficChart = null;
let protocolChart = null;

async function loadDashboard() {
    const page = document.getElementById('page-dashboard');
    page.innerHTML = `
        <div class="page-header">
            <h1>Dashboard</h1>
            <p>Network security overview</p>
        </div>
        <div class="stats-grid" id="stats-cards">
            <div class="stat-card">
                <div class="label">Uptime</div>
                <div class="value" id="stat-uptime">--</div>
            </div>
            <div class="stat-card">
                <div class="label">Total Alerts</div>
                <div class="value" id="stat-total-alerts">--</div>
            </div>
            <div class="stat-card">
                <div class="label">Unacknowledged</div>
                <div class="value critical" id="stat-unacked">--</div>
            </div>
            <div class="stat-card">
                <div class="label">Active Rules</div>
                <div class="value" id="stat-rules">--</div>
            </div>
            <div class="stat-card">
                <div class="label">Capture Device</div>
                <div class="value" id="stat-device" style="font-size:16px;">--</div>
            </div>
        </div>
        <div class="chart-grid">
            <div class="chart-card">
                <h3>Traffic (Last 2 Hours)</h3>
                <div class="chart-container">
                    <canvas id="traffic-chart"></canvas>
                </div>
            </div>
            <div class="chart-card">
                <h3>Protocol Distribution</h3>
                <div class="chart-container">
                    <canvas id="protocol-chart"></canvas>
                </div>
            </div>
        </div>
        <div class="table-card">
            <div class="table-header">
                <h3>Recent Alerts</h3>
                <a href="#/alerts" class="btn btn-sm">View All</a>
            </div>
            <table>
                <thead>
                    <tr>
                        <th>Time</th>
                        <th>Severity</th>
                        <th>Message</th>
                        <th>Source</th>
                        <th>Destination</th>
                    </tr>
                </thead>
                <tbody id="recent-alerts">
                    <tr><td colspan="5" class="empty-state">Loading...</td></tr>
                </tbody>
            </table>
        </div>
    `;

    // Load data in parallel
    const [statusData, alertsData, trafficData] = await Promise.all([
        api('/status'),
        api('/alerts?per_page=10'),
        api('/traffic/stats?hours=2'),
    ]);

    // Update status cards
    updateDashboardStats(statusData);

    // Render recent alerts
    renderRecentAlerts(alertsData.alerts || []);

    // Render charts
    renderTrafficChart(trafficData.stats || []);
    renderProtocolChart(trafficData.stats || []);
}

function updateDashboardStats(data) {
    const el = (id) => document.getElementById(id);
    if (el('stat-uptime') && data.uptime_seconds !== undefined) {
        el('stat-uptime').textContent = formatUptime(data.uptime_seconds);
    }
    if (el('stat-total-alerts') && data.total_alerts !== undefined) {
        el('stat-total-alerts').textContent = data.total_alerts;
    }
    if (el('stat-unacked') && data.unacknowledged_alerts !== undefined) {
        el('stat-unacked').textContent = data.unacknowledged_alerts;
    }
    if (el('stat-rules') && data.rules_loaded !== undefined) {
        el('stat-rules').textContent = data.rules_loaded;
    }
    if (el('stat-device') && data.capture_device) {
        el('stat-device').textContent = data.capture_device;
    }
}

function renderRecentAlerts(alerts) {
    const tbody = document.getElementById('recent-alerts');
    if (!tbody) return;

    if (alerts.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No alerts yet</td></tr>';
        return;
    }

    tbody.innerHTML = alerts.map(alert => {
        const time = new Date(alert.timestamp).toLocaleString();
        const src = [alert.src_ip, alert.src_port].filter(Boolean).join(':');
        const dst = [alert.dst_ip, alert.dst_port].filter(Boolean).join(':');
        return `
            <tr>
                <td>${time}</td>
                <td><span class="severity ${alert.severity}">${alert.severity}</span></td>
                <td>${escapeHtml(alert.msg)}</td>
                <td>${src || '--'}</td>
                <td>${dst || '--'}</td>
            </tr>
        `;
    }).join('');
}

function renderTrafficChart(stats) {
    const ctx = document.getElementById('traffic-chart');
    if (!ctx) return;

    if (trafficChart) {
        trafficChart.destroy();
    }

    const labels = stats.map(s => {
        const d = new Date(s.interval_start);
        return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    });

    trafficChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels,
            datasets: [
                {
                    label: 'Packets',
                    data: stats.map(s => s.total_packets),
                    borderColor: '#3b82f6',
                    backgroundColor: 'rgba(59, 130, 246, 0.1)',
                    fill: true,
                    tension: 0.3,
                    pointRadius: 0,
                },
                {
                    label: 'SYN',
                    data: stats.map(s => s.syn_count),
                    borderColor: '#f97316',
                    borderDash: [4, 4],
                    tension: 0.3,
                    pointRadius: 0,
                },
            ],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    labels: { color: '#94a3b8', font: { size: 11 } },
                },
            },
            scales: {
                x: {
                    ticks: { color: '#64748b', maxTicksLimit: 12 },
                    grid: { color: 'rgba(51, 65, 85, 0.5)' },
                },
                y: {
                    ticks: { color: '#64748b' },
                    grid: { color: 'rgba(51, 65, 85, 0.5)' },
                    beginAtZero: true,
                },
            },
        },
    });
}

function renderProtocolChart(stats) {
    const ctx = document.getElementById('protocol-chart');
    if (!ctx) return;

    if (protocolChart) {
        protocolChart.destroy();
    }

    let tcp = 0, udp = 0, icmp = 0, other = 0;
    for (const s of stats) {
        tcp += s.tcp_packets;
        udp += s.udp_packets;
        icmp += s.icmp_packets;
        other += s.other_packets;
    }

    protocolChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['TCP', 'UDP', 'ICMP', 'Other'],
            datasets: [{
                data: [tcp, udp, icmp, other],
                backgroundColor: ['#3b82f6', '#8b5cf6', '#eab308', '#64748b'],
                borderWidth: 0,
            }],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: { color: '#94a3b8', font: { size: 11 }, padding: 12 },
                },
            },
        },
    });
}
