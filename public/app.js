// Interactive Javascript Logic for SSH Guardian India Web Dashboard

// State
let incidents = [
    { id: "INC-124", timestamp: getOffsetTime(120), ip: "185.220.101.5", country: "US", type: "brute_force", confidence: 98.40, attempts: 72, bytes: "0.05" },
    { id: "INC-123", timestamp: getOffsetTime(300), ip: "91.198.118.2", country: "CN", type: "credential_stuffing", confidence: 94.20, attempts: 45, bytes: "0.08" },
    { id: "INC-122", timestamp: getOffsetTime(900), ip: "192.168.1.45", country: "IN", type: "normal", confidence: 99.10, attempts: 1, bytes: "4.80" },
    { id: "INC-121", timestamp: getOffsetTime(1800), ip: "192.168.12.98", country: "IN", type: "data_exfiltration", confidence: 87.50, attempts: 1, bytes: "512.40" },
    { id: "INC-120", timestamp: getOffsetTime(3600), ip: "192.168.2.14", country: "IN", type: "ssh_tunnel_abuse", confidence: 91.20, attempts: 1, bytes: "284.10" },
    { id: "INC-119", timestamp: getOffsetTime(7200), ip: "192.168.1.110", country: "IN", type: "lateral_movement", confidence: 78.30, attempts: 1, bytes: "0.15" }
];

let blockedIps = [
    { ip: "185.220.101.5", reason: "brute_force", expires: getExpiryTime(24), active: true },
    { ip: "91.198.118.2", reason: "credential_stuffing", expires: getExpiryTime(24), active: true }
];

// Translations
const HINDI_TRANSLATIONS = {
    'brute_force': 'ब्रूट फ़ोर्स हमला (Brute Force)',
    'credential_stuffing': 'क्रेडेंशियल स्टफिंग (Credential Stuffing)',
    'ssh_tunnel_abuse': 'एसएसएच टनल दुरुपयोग (SSH Tunnel Abuse)',
    'lateral_movement': 'लेटरल मूवमेंट (Lateral Movement)',
    'data_exfiltration': 'डेटा एक्सफिल्ट्रेशन (Data Exfiltration)',
    'normal': 'सामान्य पहुंच (Normal Access)'
};

// Elements
const incidentTableBody = document.getElementById("incident-feed-body");
const blockedListContainer = document.getElementById("blocked-ips-list");
const runSimBtn = document.getElementById("run-sim-btn");
const simIpInput = document.getElementById("sim-ip");
const simScenarioSelect = document.getElementById("sim-scenario");
const engineSelect = document.getElementById("engine-select");
const langSelect = document.getElementById("lang-select");
const manualIpInput = document.getElementById("manual-ip");
const manualReasonSelect = document.getElementById("manual-reason");
const manualBlockBtn = document.getElementById("manual-block-btn");

const metricAlerts = document.getElementById("metric-alerts");
const metricBlocks = document.getElementById("metric-blocks");

const toast = document.getElementById("toast");
const toastTitle = document.getElementById("toast-title");
const toastMsg = document.getElementById("toast-message");
const toastCloseBtn = document.getElementById("toast-close-btn");

// Chart Objects
let threatChart, bandwidthChart;

// Initialize
document.addEventListener("DOMContentLoaded", () => {
    setupTabNavigation();
    initCharts();
    renderAll();
    
    // Listeners
    runSimBtn.addEventListener("click", handleSimulation);
    manualBlockBtn.addEventListener("click", handleManualBlock);
    toastCloseBtn.addEventListener("click", hideToast);
});

// Helper: time offsets
function getOffsetTime(secondsAgo) {
    const d = new Date(Date.now() - secondsAgo * 1000);
    return d.toISOString().replace('T', ' ').substring(0, 19);
}

function getExpiryTime(hoursAhead) {
    const d = new Date(Date.now() + hoursAhead * 60 * 60 * 1000);
    return d.toTimeString().substring(0, 8) + " IST";
}

// Tab navigation
function setupTabNavigation() {
    const tabButtons = document.querySelectorAll(".tab-btn");
    tabButtons.forEach(btn => {
        btn.addEventListener("click", () => {
            tabButtons.forEach(b => b.classList.remove("active"));
            btn.classList.add("active");
            
            const tabId = btn.getAttribute("data-tab");
            document.querySelectorAll(".tab-content").forEach(tc => {
                tc.classList.remove("active");
            });
            document.getElementById(tabId).classList.add("active");
        });
    });
}

// Render UI Components
function renderAll() {
    renderIncidentTable();
    renderBlockedList();
    updateMetrics();
    updateCharts();
}

function updateMetrics() {
    metricAlerts.innerText = incidents.filter(i => i.type !== 'normal').length;
    metricBlocks.innerText = blockedIps.filter(b => b.active).length;
}

function renderIncidentTable() {
    incidentTableBody.innerHTML = "";
    incidents.slice().reverse().forEach(inc => {
        const tr = document.createElement("tr");
        
        const isNormal = inc.type === 'normal';
        const labelClass = isNormal ? 'badge-normal' : 'badge-attack';
        const labelName = inc.type.replace('_', ' ').toUpperCase();
        
        tr.innerHTML = `
            <td><code>${inc.id}</code></td>
            <td>${inc.timestamp}</td>
            <td><code>${inc.ip}</code></td>
            <td><strong>${inc.country}</strong></td>
            <td><span class="badge ${labelClass}">${labelName}</span></td>
            <td>${inc.confidence.toFixed(2)}%</td>
            <td>${inc.attempts}</td>
            <td>${inc.bytes} MB</td>
        `;
        incidentTableBody.appendChild(tr);
    });
}

function renderBlockedList() {
    blockedListContainer.innerHTML = "";
    const activeBlocks = blockedIps.filter(b => b.active);
    
    if (activeBlocks.length === 0) {
        blockedListContainer.innerHTML = `<p style="color:var(--text-secondary);">No active blocked IP addresses found.</p>`;
        return;
    }
    
    activeBlocks.forEach(b => {
        const div = document.createElement("div");
        div.className = "blocked-row";
        div.innerHTML = `
            <div><strong>IP:</strong> <code>${b.ip}</code></div>
            <div><strong>Reason:</strong> <code>${b.reason.toUpperCase()}</code></div>
            <div><strong>Expires At:</strong> <code>${b.expires}</code></div>
            <div><span style="color:var(--success-green);">● Active Block</span></div>
            <div><button onclick="unblockIp('${b.ip}')">🔓 Whitelist</button></div>
        `;
        blockedListContainer.appendChild(div);
    });
}

// Global unblock handler (accessed from inline HTML)
window.unblockIp = function(ip) {
    blockedIps = blockedIps.filter(b => b.ip !== ip);
    renderAll();
    showToastNotification({
        type: 'whitelisted',
        src_ip: ip,
        timestamp: new Date().toLocaleTimeString() + " IST",
        confidence: 100,
        attack_type: 'normal',
        auth_attempts: 0
    });
};

// Manual drop trigger
function handleManualBlock() {
    const ip = manualIpInput.value.trim();
    const reason = manualReasonSelect.value;
    if (!ip) return;
    
    // Check if already blocked
    if (blockedIps.some(b => b.ip === ip && b.active)) {
        alert("IP is already in blocked registry!");
        return;
    }
    
    blockedIps.push({
        ip: ip,
        reason: reason,
        expires: getExpiryTime(24),
        active: true
    });
    
    renderAll();
}

// Charts Management
function initCharts() {
    // 1. Donut Chart
    const ctxThreat = document.getElementById("threat-chart").getContext("2d");
    threatChart = new Chart(ctxThreat, {
        type: 'doughnut',
        data: {
            labels: [],
            datasets: [{
                data: [],
                backgroundColor: ['#ff7675', '#ff9933', '#e67e22', '#fdcb6e', '#138808'],
                borderWidth: 1,
                borderColor: 'rgba(255,255,255,0.08)'
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: { color: '#ffffff', boxWidth: 12, font: { size: 10 } }
                }
            }
        }
    });

    // 2. Bar Chart
    const ctxBandwidth = document.getElementById("bandwidth-chart").getContext("2d");
    bandwidthChart = new Chart(ctxBandwidth, {
        type: 'bar',
        data: {
            labels: [],
            datasets: [
                {
                    label: 'Sent (MB)',
                    data: [],
                    backgroundColor: '#ff9933',
                    borderWidth: 0
                },
                {
                    label: 'Recv (MB)',
                    data: [],
                    backgroundColor: '#138808',
                    borderWidth: 0
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: {
                    grid: { color: 'rgba(255,255,255,0.05)' },
                    ticks: { color: '#8a9aad', font: { size: 9 } }
                },
                y: {
                    grid: { color: 'rgba(255,255,255,0.05)' },
                    ticks: { color: '#8a9aad', font: { size: 9 } }
                }
            },
            plugins: {
                legend: {
                    position: 'top',
                    labels: { color: '#ffffff', font: { size: 10 } }
                }
            }
        }
    });
}

function updateCharts() {
    // Update donut data
    const threatCounts = {};
    incidents.forEach(inc => {
        if (inc.type !== 'normal') {
            threatCounts[inc.type] = (threatCounts[inc.type] || 0) + 1;
        }
    });
    
    threatChart.data.labels = Object.keys(threatCounts).map(k => k.replace('_', ' ').toUpperCase());
    threatChart.data.datasets[0].data = Object.values(threatCounts);
    threatChart.update();
    
    // Update bar data (Top bandwidth users)
    const bandwidths = {};
    incidents.forEach(inc => {
        if (!bandwidths[inc.ip]) {
            bandwidths[inc.ip] = { sent: 0, recv: 0 };
        }
        if (inc.type === 'data_exfiltration' || inc.type === 'ssh_tunnel_abuse') {
            bandwidths[inc.ip].sent += parseFloat(inc.bytes);
            bandwidths[inc.ip].recv += parseFloat(inc.bytes) * 0.1;
        } else {
            bandwidths[inc.ip].recv += parseFloat(inc.bytes);
        }
    });
    
    const sortedIps = Object.keys(bandwidths).sort((a,b) => bandwidths[b].sent - bandwidths[a].sent).slice(0, 4);
    
    bandwidthChart.data.labels = sortedIps;
    bandwidthChart.data.datasets[0].data = sortedIps.map(ip => bandwidths[ip].sent);
    bandwidthChart.data.datasets[1].data = sortedIps.map(ip => bandwidths[ip].recv);
    bandwidthChart.update();
}

// Offline Country Lookup Sim
function simGetCountry(ip) {
    if (ip.startsWith("192.168.") || ip.startsWith("10.")) return "IN";
    const segment = parseInt(ip.split(".")[0]) || 0;
    if (segment < 80) return "IN";
    if (segment < 130) return "US";
    if (segment < 170) return "GB";
    if (segment < 200) return "CN";
    return "RU";
}

// Handle simulation triggers
function handleSimulation() {
    const ip = simIpInput.value.trim() || "45.2.19.182";
    const scenario = simScenarioSelect.value;
    const country = simGetCountry(ip);
    
    let type = "normal";
    let attempts = 1;
    let bytes = "0.02";
    let confidence = 99.00;
    
    if (scenario === 'brute_force') {
        type = "brute_force";
        attempts = 50;
        bytes = "0.04";
        confidence = 97.80;
    } else if (scenario === 'credential_stuffing') {
        type = "credential_stuffing";
        attempts = 40;
        bytes = "0.05";
        confidence = 94.60;
    } else if (scenario === 'data_exfiltration') {
        type = "data_exfiltration";
        attempts = 1;
        bytes = "480.00";
        confidence = 89.20;
    } else if (scenario === 'tunnel_abuse') {
        type = "ssh_tunnel_abuse";
        attempts = 1;
        bytes = "310.20";
        confidence = 91.50;
    } else if (scenario === 'lateral_movement') {
        type = "lateral_movement";
        attempts = 1;
        bytes = "0.12";
        confidence = 79.40;
    }
    
    const newInc = {
        id: "INC-" + Math.floor(Math.random() * 900 + 100),
        timestamp: getOffsetTime(0),
        ip: ip,
        country: country,
        type: type,
        confidence: confidence,
        attempts: attempts,
        bytes: bytes
    };
    
    incidents.push(newInc);
    
    // Auto block if attack
    if (type !== 'normal') {
        // Remove existing block if any and update
        blockedIps = blockedIps.filter(b => b.ip !== ip);
        blockedIps.push({
            ip: ip,
            reason: type,
            expires: getExpiryTime(24),
            active: true
        });
    }
    
    renderAll();
    
    // Trigger toast notification
    showToastNotification(newInc);
    
    // Reset IP for next simulator run
    simIpInput.value = `${Math.floor(Math.random()*210+40)}.${Math.floor(Math.random()*240+10)}.${Math.floor(Math.random()*240+10)}.${Math.floor(Math.random()*253+1)}`;
}

// Toast alerts helper
function showToastNotification(inc) {
    const isHindi = langSelect.value === 'hi';
    
    toast.className = "toast-visible";
    
    if (inc.type === 'normal') {
        toast.style.borderLeftColor = "var(--success-green)";
        toastTitle.style.color = "var(--success-green)";
        
        if (isHindi) {
            toastTitle.innerText = "सुरक्षा अद्यतन (Security Update)";
            toastMsg.innerHTML = `IP <strong>${inc.ip}</strong> (${inc.country}) ने सामान्य रूप से सफलतापूर्वक प्रवेश किया।`;
        } else {
            toastTitle.innerText = "SECURITY UPDATE";
            toastMsg.innerHTML = `IP <strong>${inc.ip}</strong> (${inc.country}) accessed system successfully (NORMAL).`;
        }
    } else if (inc.type === 'normal' && inc.attempts === 0) { // Whitelisted trigger
        toast.style.borderLeftColor = "var(--accent-blue)";
        toastTitle.style.color = "var(--accent-blue)";
        
        if (isHindi) {
            toastTitle.innerText = "फायरवॉल अपडेट (Firewall Update)";
            toastMsg.innerHTML = `IP <strong>${inc.src_ip}</strong> को श्वेतसूची (Whitelist) में जोड़ दिया गया है।`;
        } else {
            toastTitle.innerText = "FIREWALL WHITE-LISTED";
            toastMsg.innerHTML = `IP <strong>${inc.src_ip}</strong> was manually whitelisted.`;
        }
    } else {
        // Threat alert
        toast.style.borderLeftColor = "var(--alert-red)";
        toastTitle.style.color = "var(--alert-red)";
        
        const label = inc.type.replace('_', ' ').toUpperCase();
        
        if (isHindi) {
            const hindiLabel = HINDI_TRANSLATIONS[inc.type] || inc.type;
            toastTitle.innerText = "सुरक्षा चेतावनी (Security Threat)";
            toastMsg.innerHTML = `
                हमले का प्रकार: <strong>${hindiLabel}</strong><br>
                स्रोत आईपी: <code>${inc.ip}</code> (${inc.country})<br>
                आत्मविश्वास: ${inc.confidence.toFixed(2)}% | लॉगिन प्रयास: ${inc.attempts}<br>
                <strong>कार्रवाई:</strong> फायरवॉल द्वारा ब्लॉक कर दिया गया है।
            `;
        } else {
            toastTitle.innerText = "SECURITY INTRUSION BLOCKED";
            toastMsg.innerHTML = `
                Intrusion Detected: <strong>${label}</strong><br>
                Source IP: <code>${inc.ip}</code> (${inc.country})<br>
                Confidence: ${inc.confidence.toFixed(2)}% | Attempts: ${inc.attempts}<br>
                <strong>Action:</strong> IP added to firewall drops.
            `;
        }
    }
    
    // Auto hide after 8s
    setTimeout(hideToast, 8000);
}

function hideToast() {
    toast.className = "toast-hidden";
}
