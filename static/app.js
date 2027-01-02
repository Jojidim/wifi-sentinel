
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
    const live_alerts = document.getElementById("live_alerts_list")
    const scans_table = document.getElementById("scans_table_body")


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


    //displays live threat alerts
    live_alerts.innerHTML = ""
    if (alerts.length === 0){
        const p = document.createElement("p")
        p.textContent = ("No active threats detected")
        live_alerts.append(p)
    }
    else{
        alerts.forEach(alert => { const card = document.createElement("div")
            card.className = "alert_card"

            const title = document.createElement("strong")
            const desc = document.createElement("p")
            title.textContent = (`${alert.threat_type}: ${alert.ssid || "<Hidden>" }`)
            desc.textContent = (`${alert.details} (${alert.timestamp})`)
            card.appendChild(title)
            card.appendChild(desc)

            live_alerts.append(card)
                    });
        }

//displays detected network
scans_table.innerHTML = ""
    scans.forEach(scan => { 
        const tr = document.createElement("tr")
        const td1 = document.createElement("td")
        const td2 = document.createElement("td")
        const td3= document.createElement("td")
        const td4 = document.createElement("td")
        const td5 = document.createElement("td")
        const td6 = document.createElement("td")
        
        td1.textContent = scan.ssid || "<Hidden>"
        td2.textContent = scan.bssid
        td3.textContent = `${scan.rssi} dBm`
        td4.textContent = scan.encryption || "<UNKNOWN>"
        td5.textContent = scan.channel
        td6.textContent = scan.timestamp

        tr.append(td1)
        tr.append(td2)
        tr.append(td3)
        tr.append(td4)
        tr.append(td5)
        tr.append(td6)

        scans_table.append(tr)
    });
        
}

const simBtn = document.getElementById("simulate_btn")
simBtn.addEventListener("click", async () => {await fetch("/api/simulate", {method: "POST"}); await fetchDashboardData()})



fetchDashboardData()
setInterval(fetchDashboardData, 3000)
