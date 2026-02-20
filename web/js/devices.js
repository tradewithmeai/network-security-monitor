// Devices page - network device inventory

async function loadDevices() {
    const page = document.getElementById('page-devices');

    page.innerHTML = `
        <div class="page-header">
            <h1>Devices</h1>
            <p>Discovered network devices</p>
        </div>
        <div class="table-card">
            <div class="table-header">
                <h3>Device Inventory</h3>
                <div class="table-controls">
                    <button class="btn btn-sm" onclick="loadDevices();">Refresh</button>
                </div>
            </div>
            <table>
                <thead>
                    <tr>
                        <th>MAC Address</th>
                        <th>IPv4</th>
                        <th>Vendor</th>
                        <th>Packets</th>
                        <th>Traffic</th>
                        <th>DNS Queries</th>
                        <th>Alerts</th>
                        <th>First Seen</th>
                        <th>Last Seen</th>
                    </tr>
                </thead>
                <tbody id="devices-tbody">
                    <tr><td colspan="9" class="empty-state">Loading...</td></tr>
                </tbody>
            </table>
        </div>
    `;

    const data = await api('/devices?limit=200');
    renderDevicesTable(data.devices || []);
}

function renderDevicesTable(devices) {
    const tbody = document.getElementById('devices-tbody');
    if (!tbody) return;

    if (devices.length === 0) {
        tbody.innerHTML = '<tr><td colspan="9" class="empty-state">No devices discovered yet</td></tr>';
        return;
    }

    tbody.innerHTML = devices.map(d => {
        const alertClass = d.alert_count > 0 ? 'style="color:var(--danger);font-weight:600"' : '';
        return `
            <tr>
                <td><code>${escapeHtml(d.mac_address)}</code></td>
                <td>${d.last_ipv4 || '--'}</td>
                <td>${d.vendor ? escapeHtml(d.vendor) : '<span style="color:var(--text-muted)">Unknown</span>'}</td>
                <td>${formatNumber(d.total_packets)}</td>
                <td>${formatBytes(d.total_bytes)}</td>
                <td>${formatNumber(d.dns_query_count)}</td>
                <td ${alertClass}>${d.alert_count}</td>
                <td>${timeAgo(d.first_seen)}</td>
                <td>${timeAgo(d.last_seen)}</td>
            </tr>
        `;
    }).join('');
}
