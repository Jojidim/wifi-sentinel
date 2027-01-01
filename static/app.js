
async function fetchDashboardData() {
try{
    //get response
    const resScans = await fetch("/api/scans"); 
    const resAlerts = await fetch("/api/alerts");
    
    //convert
    const scansData = await resScans.json();
    const alertsData = await resAlerts.json();

    updateKPIs(scansData, alertsData)

}
catch (error) { 
    console.error("Failed to fetch dashboard data: ", error)

}
}

function updateKPIs(scans, alerts){
    const total_net = document.getElementById("stat_total_networks")
    const active_alerts = document.getElementById("stat_active_alerts")
    const insecure_count = document.getElementById("stat_insecure_count")
    const strongest_rssi = document.getElementById("stat_strongest_rssi")
    const system_status = document.getElementById("system_status")

    //display numbers
    total_net.textContent = scans.length
    active_alerts.textContent = alerts.length
    insecure_count.textContent = scans.filter(scan => ["OPEN", "NONE", "WEP"].includes(( scan.encryption || "" ).toUpperCase().trim())).length

    //display strongest signal
    if (scans.length > 0){
        const rssi_values = scans.map(scan => Number(scan.rssi))    
        const max_rssi = Math.max(...rssi_values)
        strongest_rssi.textContent = `${max_rssi} dBm`
    }
    else{
        strongest_rssi.textContent = `-- dBm`
    }

    //display system status
    if (alerts.length > 0){
        system_status.textContent = "THREAT DETECTED"
        system_status.className = "status_threat"
    }
    else{
        system_status.textContent = "CLEAR"
        system_status.className = "status_safe"
    }

}

fetchDashboardData()
setInterval(fetchDashboardData, 3000)

