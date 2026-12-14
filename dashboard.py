import streamlit as st
import pandas as pd
import paramiko
import json
import os
import re
from datetime import datetime

# ==========================================
# KONFIGURASI DASHBOARD
# ==========================================

st.set_page_config(
    page_title="Automated Remediation Dashboard",
    page_icon="🛡️",
    layout="wide"
)

LOG_FILE = "incident_history.json"

ROUTER_IP = "192.168.56.10"
ROUTER_USER = "admin"

INTERFACES = [
    "ether1",
    "ether2",
    "vlan505-lab",
    "vlan514-dekanat",
    "vlan600-anomali"
]

# ==========================================
# MEMBACA RIWAYAT INSIDEN
# ==========================================

def load_incidents():
    if not os.path.exists(LOG_FILE):
        return []

    try:
        with open(LOG_FILE, "r") as file:
            data = json.load(file)
        return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        return []

# ==========================================
# KONEKSI KE MIKROTIK
# ==========================================

def get_interface_status(password):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(
        paramiko.AutoAddPolicy()
    )

    try:
        client.connect(
            hostname=ROUTER_IP,
            port=22,
            username=ROUTER_USER,
            password=password,
            timeout=10,
            banner_timeout=10,
            auth_timeout=10,
            look_for_keys=False,
            allow_agent=False
        )

        stdin, stdout, stderr = client.exec_command(
            "/interface print terse"
        )

        output = stdout.read().decode(
            "utf-8", errors="replace"
        )

        error = stderr.read().decode(
            "utf-8", errors="replace"
        )

        if error.strip():
            return {}, error.strip()

        results = {}

        for line in output.splitlines():
            match = re.search(
                r'^\s*\d+\s+([A-Z]*)\s+.*?name="?([^"\s"]+)',
                line
            )

            if not match:
                continue

            flags = match.group(1)
            name = match.group(2)

            if "X" in flags:
                status = "Disabled"
            elif "R" in flags:
                status = "Running"
            else:
                status = "Enabled / Not Running"

            results[name] = status

        return results, None

    except Exception as error:
        return {}, str(error)

    finally:
        client.close()

# ==========================================
# JUDUL DASHBOARD
# ==========================================

st.title("🛡️ Automated Remediation Dashboard")

st.caption(
    "Real-Time Network Monitoring | "
    "Analytics | Self-Healing System"
)

st.divider()

# ==========================================
# SIDEBAR
# ==========================================

st.sidebar.title("⚙️ Dashboard Settings")

router_password = st.sidebar.text_input(
    "Password MikroTik",
    type="password"
)

st.sidebar.info(
    "Monitoring dilakukan melalui koneksi SSH "
    "ke MikroTik."
)

st.sidebar.caption(
    "Automatic refresh: 10 detik"
)

# ==========================================
# DASHBOARD UTAMA
# ==========================================

@st.fragment(run_every="10s")
def dashboard_content():
    st.caption(
    f"🕒 Pembaruan terakhir: "
    f"{datetime.now().strftime('%H:%M:%S')}"
    )

    incidents = load_incidents()
    df = pd.DataFrame(incidents)

    # ======================================
    # NETWORK MONITORING
    # ======================================

    st.header("🖥️ Network Monitoring")

    if router_password:
        interface_data, connection_error = (
            get_interface_status(router_password)
        )

        if connection_error:
            st.error(
                "Koneksi MikroTik gagal: "
                + connection_error
            )
        else:
            st.success(
                "Terhubung ke MikroTik: "
                + ROUTER_IP
            )

            columns = st.columns(5)

            for index, interface in enumerate(INTERFACES):
                status = interface_data.get(
                    interface,
                    "Unknown"
                )

                with columns[index]:
                    st.metric(
                        label=interface,
                        value=status
                    )

                    if status == "Running":
                        st.success("Aktif")
                    elif status == "Disabled":
                        st.error("Nonaktif")
                    else:
                        st.warning(status)

    else:
        st.warning(
            "Masukkan password MikroTik pada sidebar "
            "untuk menampilkan status interface."
        )

    st.divider()
   
    # ======================================
    # NETWORK ANALYTICS
    # ======================================

    st.header("📊 Network Analytics")

    if not df.empty:

        total_incidents = len(df)

        df["mttr"] = pd.to_numeric(
            df["mttr"],
            errors="coerce"
        )

        avg_mttr = df["mttr"].mean()

        # Ringkasan utama
        col1, col2 = st.columns(2)

        col1.metric(
            "Total Gangguan",
            total_incidents,
            help="Jumlah seluruh insiden yang tercatat."
        )

        col2.metric(
            "Rata-rata Waktu Pemulihan",
            f"{avg_mttr:.3f} detik"
        )

        st.divider()

        # Perbandingan waktu pemulihan
        st.subheader(
            "Perbandingan Waktu Pemulihan"
        )

        recovery_df = df[
            ["scenario", "target", "mttr"]
        ].dropna(subset=["mttr"]).copy()

        recovery_df["Jenis Gangguan"] = (
            recovery_df["scenario"]
            .str.replace("A - ", "", regex=False)
            .str.replace("B - ", "", regex=False)
        )

        recovery_df = recovery_df.rename(
            columns={
                "target": "Target",
                "mttr": "Waktu Pemulihan (detik)"
            }
        )

        st.dataframe(
            recovery_df[
                [
                    "Jenis Gangguan",
                    "Target",
                    "Waktu Pemulihan (detik)"
                ]
            ],
            use_container_width=True,
            hide_index=True
        )

        st.divider()

        # Kesimpulan otomatis
        if not recovery_df.empty:

            fastest = recovery_df.loc[
                recovery_df[
                    "Waktu Pemulihan (detik)"
                ].idxmin()
            ]

            st.subheader("Kesimpulan Analisis")

            st.success(
                f"Gangguan {fastest['Jenis Gangguan']} "
                f"merupakan gangguan dengan waktu "
                f"penanganan tercepat, yaitu "
                f"{fastest['Waktu Pemulihan (detik)']:.3f} detik."
            )

            st.caption(
                "Analisis menggunakan data insiden "
                "yang tersimpan pada incident_history.json."
            )

    else:
        st.info(
            "Belum terdapat data gangguan jaringan."
        )

    # ======================================
    # SELF-HEALING ANALYTICS
    # ======================================

    st.header("🛡️ Self-Healing Analytics")

    if not df.empty and "mttr" in df.columns:

        df["mttr"] = pd.to_numeric(
            df["mttr"],
            errors="coerce"
        )

        valid_mttr = df["mttr"].dropna()

        total = len(df)

        average_mttr = (
            valid_mttr.mean()
            if not valid_mttr.empty
            else 0
        )

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "Total Remediasi Tercatat",
            total
        )

        col2.metric(
            "Rata-rata Recovery Time",
            f"{average_mttr:.3f} detik"
        )

        
        if "success" in df.columns:
            valid_success = df["success"].dropna()

            if not valid_success.empty:
                success_rate = (
                    valid_success.astype(bool).mean() * 100
                )

                col3.metric(
                    "Tingkat Keberhasilan",
                    f"{success_rate:.1f}%"
                )
            else:
                col3.metric(
                    "Tingkat Keberhasilan",
                    "Belum tersedia"
                )
        else:
            col3.metric(
                "Tingkat Keberhasilan",
                "Belum tersedia"
            )

    else:
        st.info(
            "Belum terdapat data remediasi."
        )

    st.divider()

    # ======================================
    # RIWAYAT INSIDEN
    # ======================================

    st.header("📋 Riwayat Penanganan Insiden")

    if not df.empty:

        display_df = df.rename(
            columns={
                "scenario": "Skenario",
                "target": "Target",
                "action": "Tindakan",
                "mttr": "MTTR (detik)",
                "timestamp": "Waktu"
            }
        )

        st.dataframe(
            display_df,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info(
            "Belum terdapat riwayat insiden."
        )

    st.divider()

    # ======================================
    # IP YANG DIBLOKIR
    # ======================================

    st.header("🚫 Blocked IP Address")

    if not df.empty:

        blocked_ips = df[
            df["scenario"] == "B - ICMP Flood"
        ]["target"].unique()

        if len(blocked_ips) > 0:
            for ip in blocked_ips:
                st.error(f"IP Address: {ip}")
        else:
            st.success(
                "Belum terdapat IP yang tercatat diblokir."
            )

    else:
        st.info(
            "Belum terdapat data alamat IP."
        )

    st.divider()

    st.caption(
        "Automated Remediation System | "
        "MikroTik Network Monitoring"
    )

# ==========================================
# MENAMPILKAN DASHBOARD
# ==========================================

dashboard_content()