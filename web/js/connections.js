// Connections page - live flows + top talkers

let topTalkersChart = null;

function formatGeo(geo) {
    if (!geo) return '<span style="color:var(--text-muted)">Local</span>';
    const parts = [];
    if (geo.country_code) parts.push(geo.country_code);
    if (geo.city) parts.push(geo.city);
    return parts.length > 0 ? parts.join(', ') : '<span style="color:var(--text-muted)">-</span>';
}

async function loadConnections() {
    const page = document.getElementById('page-connections');

    page.innerHTML = `
        <div class="page-header">
            <h1>Connections</h1>
            <p>Active network flows and top talkers</p>
        </div>
        <div class="chart-grid">
            <div class="chart-card">
                <h3>Top Talkers (Last 24h by Bytes)</h3>
                <div class="chart-container">
                    <canvas id="top-talkers-chart"></canvas>
                </div>
            </div>
            <div class="chart-card">
                <h3>Summary</h3>
                <div id="conn-summary" class="summary-stats">
                    <div class="empty-state">Loading...</div>
                </div>
            </div>
        </div>
        <div class="table-card">
            <div class="table-header">
                <h3>Active Connections</h3>
                <div class="table-controls">
                    <button class="btn btn-sm" onclick="loadConnections();">Refresh</button>
                </div>
            </div>
            <table>
                <thead>
                    <tr>
                        <th>Protocol</th>
                        <th>Source</th>
                        <th>Src Location</th>
                        <th>Destination</th>
                        <th>Dst Location</th>
                        <th>State</th>
                        <th>Pkts Out</th>
                        <th>Pkts In</th>
                        <th>Bytes Out</th>
                        <th>Bytes In</th>
                        <th>Last Seen</th>
                    </tr>
                </thead>
                <tbody id="connections-tbody">
                    <tr><td colspan="11" class="empty-state">Loading...</td></tr>
                </tbody>
            </table>
        </div>
    `;

    const [connData, talkersData] = await Promise.all([
        api('/connections?limit=200'),
        api('/top-talkers?hours=24&limit=10'),
    ]);

    renderConnectionsTable(connData.connections || []);
    renderTopTalkersChart(talkersData.top_talkers || []);
    renderConnSummary(connData.connections || []);
}

function renderConnectionsTable(conns) {
    const tbody = document.getElementById('connections-tbody');
    if (!tbody) return;

    if (conns.length === 0) {
        tbody.innerHTML = '<tr><td colspan="11" class="empty-state">No active connections</td></tr>';
        return;
    }

    tbody.innerHTML = conns.map(c => {
        const stateClass = c.state === 'established' ? 'success' :
                           c.state === 'new' ? 'info' :
                           c.state === 'closed' ? 'low' : 'medium';
        return `
            <tr>
                <td><span class="proto-badge ${c.protocol.toLowerCase()}">${c.protocol}</span></td>
                <td>${c.src_ip}:${c.src_port}</td>
                <td>${formatGeo(c.src_geo)}</td>
                <td>${c.dst_ip}:${c.dst_port}</td>
                <td>${formatGeo(c.dst_geo)}</td>
                <td><span class="severity ${stateClass}">${c.state}</span></td>
                <td>${formatNumber(c.packets_to_dst)}</td>
                <td>${formatNumber(c.packets_to_src)}</td>
                <td>${formatBytes(c.bytes_to_dst)}</td>
                <td>${formatBytes(c.bytes_to_src)}</td>
                <td>${timeAgo(c.last_seen)}</td>
            </tr>
        `;
    }).join('');
}

function renderTopTalkersChart(talkers) {
    const ctx = document.getElementById('top-talkers-chart');
    if (!ctx || talkers.length === 0) return;

    const labels = talkers.map(t => {
        const ip = t.ip_address.length > 18 ? t.ip_address.slice(0, 16) + '..' : t.ip_address;
        if (t.geo && t.geo.country_code) return `${ip} (${t.geo.country_code})`;
        return ip;
    });
    const data = talkers.map(t => t.total_bytes);
    const colors = talkers.map((t, i) =>
        t.direction === 'src' ? 'rgba(59, 130, 246, 0.7)' : 'rgba(139, 92, 246, 0.7)'
    );

    if (topTalkersChart) {
        topTalkersChart.destroy();
    }

    topTalkersChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels,
            datasets: [{
                label: 'Bytes',
                data,
                backgroundColor: colors,
                borderWidth: 0,
                borderRadius: 4,
            }],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            animation: false,
            indexAxis: 'y',
            plugins: {
                legend: { display: false },
                tooltip: {
                    callbacks: {
                        label: (ctx) => formatBytes(ctx.raw),
                    },
                },
            },
            scales: {
                x: {
                    ticks: {
                        color: '#64748b',
                        callback: (v) => formatBytes(v),
                    },
                    grid: { color: 'rgba(51, 65, 85, 0.5)' },
                },
                y: {
                    ticks: { color: '#94a3b8', font: { size: 11 } },
                    grid: { display: false },
                },
            },
        },
    });
}

function renderConnSummary(conns) {
    const el = document.getElementById('conn-summary');
    if (!el) return;

    const total = conns.length;
    const established = conns.filter(c => c.state === 'established').length;
    const tcpCount = conns.filter(c => c.protocol === 'TCP').length;
    const udpCount = conns.filter(c => c.protocol === 'UDP').length;
    const totalBytes = conns.reduce((s, c) => s + c.bytes_to_dst + c.bytes_to_src, 0);

    el.innerHTML = `
        <div class="summary-item"><span class="summary-label">Total Flows</span><span class="summary-value">${total}</span></div>
        <div class="summary-item"><span class="summary-label">Established</span><span class="summary-value">${established}</span></div>
        <div class="summary-item"><span class="summary-label">TCP</span><span class="summary-value">${tcpCount}</span></div>
        <div class="summary-item"><span class="summary-label">UDP</span><span class="summary-value">${udpCount}</span></div>
        <div class="summary-item"><span class="summary-label">Total Traffic</span><span class="summary-value">${formatBytes(totalBytes)}</span></div>
    `;
}
