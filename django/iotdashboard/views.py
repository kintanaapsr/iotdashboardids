from django.shortcuts import render
from django.conf import settings
from django.http import JsonResponse
from influxdb import InfluxDBClient
from collections import Counter
from datetime import datetime, timedelta, timezone
from django.views.decorators.http import require_POST
import random
import json
import requests
import os
import time

def home(request):
    return render(request, 'iotdashboard/home.html')

def get_first_value(result, default=0):
    try:
        value = result["results"][0]["series"][0]["values"][0][1]
        return value if value is not None else default
    except Exception:
        return default


def get_series_values(result):
    try:
        return result["results"][0]["series"][0]["values"]
    except Exception:
        return []


def format_influx_time(value):
    try:
        if isinstance(value, str):
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            dt = dt + timedelta(hours=7)
            return dt.strftime("%Y-%m-%d %H:%M")

        if isinstance(value, int):
            dt = datetime.fromtimestamp(value / 1_000_000_000)
            dt = dt + timedelta(hours=7)
            return dt.strftime("%Y-%m-%d %H:%M")

        return "-"
    except Exception:
        return "-"

def format_chart_time(value):
    try:
        if isinstance(value, str):
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            dt = dt + timedelta(hours=7)
            return dt.strftime("%H:%M")

        if isinstance(value, int):
            dt = datetime.fromtimestamp(value / 1_000_000_000)
            dt = dt + timedelta(hours=7)
            return dt.strftime("%H:%M")

        return "-"
    except Exception:
        return "-"

def get_system_status(total_requests, detected_alerts):
    """
    Status global untuk halaman Home.
    """
    if detected_alerts > 0:
        return {
            "label": "Under Attack",
            "level": "alert",
            "description": "Snort mendeteksi adanya alert pada 5 menit terakhir."
        }

    if total_requests >= 100:
        return {
            "label": "Warning",
            "level": "warning",
            "description": "Traffic meningkat, tetapi belum ada alert dari Snort."
        }

    return {
        "label": "Normal",
        "level": "normal",
        "description": "Tidak ada indikasi serangan pada 5 menit terakhir."
    }

def overview_data(request):
    range_time = "5m"
    range_seconds = 5 * 60 

    protocols = {
        "mqtt": "MQTT",
        "rest": "REST API",
        "coap": "CoAP",
        "grpc": "gRPC",
    }

    alert_keywords = {
        "mqtt": "MQTT",
        "rest": "REST",
        "coap": "CoAP",
        "grpc": "gRPC",
    }

    protocol_activity = []
    traffic_labels = []
    traffic_data = []
    total_requests = 0


    # =========================
    # Summary: Total Requests
    # =========================
    q_total_requests = f"""
    SELECT SUM(request_count)
    FROM protocol_metrics
    WHERE time > now() - {range_time}
    """

    total_requests_result = query_influx(q_total_requests)
    total_requests = int(get_first_value(total_requests_result, 0))

    # =========================
    # Summary: Detected Alerts
    # =========================
    q_detected_alerts = f"""
    SELECT COUNT(msg)
    FROM snort_alerts
    WHERE time > now() - {range_time}
    """

    detected_alerts_result = query_influx(q_detected_alerts)
    detected_alerts = int(get_first_value(detected_alerts_result, 0))

    # System Status
    system_status = get_system_status(total_requests, detected_alerts)

    # =========================
    # Summary: Average Latency
    # =========================
    q_avg_latency = f"""
    SELECT MEAN(latency_ms)
    FROM protocol_metrics
    WHERE time > now() - {range_time}
    """

    avg_latency_result = query_influx(q_avg_latency)
    avg_latency_value = float(get_first_value(avg_latency_result, 0))

    # =========================
    # Summary: Throughput
    # Throughput Mbps = total bytes * 8 / durasi detik / 1.000.000
    # =========================
    q_payload_size = f"""
    SELECT SUM(payload_size_bytes)
    FROM protocol_metrics
    WHERE time > now() - {range_time}
    """

    payload_result = query_influx(q_payload_size)
    total_payload_bytes = float(get_first_value(payload_result, 0))

    throughput_kibps = (total_payload_bytes / 1024) / range_seconds

    # =========================
    # Protocol Activity
    # =========================
    for proto_key, proto_name in protocols.items():
        # Total request per protocol dalam 5 menit terakhir
        q_request = f"""
        SELECT SUM(request_count)
        FROM protocol_metrics
        WHERE time > now() - {range_time}
        AND protocol = '{proto_key}'
        """

        request_result = query_influx(q_request)
        request_count = int(get_first_value(request_result, 0))

        # Avg latency per protocol dalam 5 menit terakhir
        q_latency = f"""
        SELECT MEAN(latency_ms)
        FROM protocol_metrics
        WHERE time > now() - {range_time}
        AND protocol = '{proto_key}'
        """

        latency_result = query_influx(q_latency)
        latency_value = float(get_first_value(latency_result, 0))

        # Last update per protocol
        q_last_update = f"""
        SELECT LAST(request_count)
        FROM protocol_metrics
        WHERE protocol = '{proto_key}'
        """

        last_update_result = query_influx(q_last_update)

        try:
            last_time_raw = last_update_result["results"][0]["series"][0]["values"][0][0]
            last_update_raw = format_influx_time(last_time_raw)
        except Exception:
            last_update_raw = "-"

        if request_count == 0:
            last_update = "No recent data"
        else:
            last_update = last_update_raw

        # Alert per protocol dari Snort msg
        keyword = alert_keywords[proto_key]

        q_alert_proto = f"""
        SELECT COUNT(msg)
        FROM snort_alerts
        WHERE time > now() - {range_time}
        AND msg =~ /{keyword}/
        """

        alert_proto_result = query_influx(q_alert_proto)
        protocol_alert_count = int(get_first_value(alert_proto_result, 0))

         # Status dan reason
        if protocol_alert_count > 0:
            status = "Alert"
            reason = "Snort alert detected"
        elif request_count >= 100:
            status = "Warning"
            reason = "High request count"
        elif request_count == 0:
            status = "Normal"
            reason = "No recent traffic"
        else:
            status = "Normal"
            reason = "Normal traffic"

        protocol_activity.append({
            "protocol": proto_name,
            "status": status,
            "request_count": request_count,
            "avg_latency": f"{latency_value:.2f} ms",
            "last_update": last_update,
            "reason": reason,
        })

        traffic_labels.append(proto_name)
        traffic_data.append(request_count)

    # =========================
    # Alert Timeline
    # =========================
    q_alert_timeline = f"""
    SELECT COUNT(msg)
    FROM snort_alerts
    WHERE time > now() - {range_time}
    GROUP BY time(30s) fill(0)
    """

    alert_timeline_result = query_influx(q_alert_timeline)
    alert_values = get_series_values(alert_timeline_result)

    alert_labels = []
    alert_data = []

    for row in alert_values:
        # row format: [time, count]
        alert_labels.append(format_chart_time(row[0]))
        alert_data.append(int(row[1]) if row[1] is not None else 0)

    if not alert_labels:
        alert_labels = ["-"]
        alert_data = [0]

    data = {
        "summary_cards": {
            "total_requests": total_requests,
            "detected_alerts": detected_alerts,
            "avg_latency": f"{avg_latency_value:.2f} ms",
            "throughput": f"{throughput_kibps:.3f} KiB/s",
        },
        "system_status": system_status,
        "protocol_activity": protocol_activity,
        "traffic_distribution": {
            "labels": traffic_labels,
            "data": traffic_data,
        },
        "alert_timeline": {
            "labels": alert_labels,
            "data": alert_data,
        },
        "last_updated": (datetime.utcnow() + timedelta(hours=7)).strftime("%H:%M:%S"),
        "data_range": "Last 5 minutes",
        "auto_refresh": "5 seconds",
    }

    return JsonResponse(data)

def monitoring(request):
    return render(request, 'iotdashboard/monitoring.html')

INFLUX_URL = "http://influxdb:8086/query"
INFLUX_DB = "iot_data"
INFLUX_AUTH = ("admin", "admin123")

def query_influx(q):
    response = requests.get(
        INFLUX_URL,
        params={
            "db": INFLUX_DB,
            "q": q
        },
        auth=INFLUX_AUTH,
        timeout=10
    )
    response.raise_for_status()
    return response.json()

def parse_influx_series(data):
    results = data.get("results", [])

    if not results or "series" not in results[0]:
        return {}

    series = results[0]["series"][0]
    columns = series["columns"]
    values = series.get("values", [])

    parsed = {}

    for row in values:
        item = dict(zip(columns, row))
        time_value = item.get("time")

        metric_value = 0
        for key in item:
            if key != "time":
                metric_value = item.get(key) or 0

        parsed[time_value] = metric_value

    return parsed

def format_time_label(time_str, duration="5m"):
    try:
        dt = datetime.replace(
            datetime.fromisoformat(time_str.replace("Z", "+00:00")),
            tzinfo=timezone.utc
        )
        dt = dt + timedelta(hours=7)

        if duration in ["1m", "5m"]:
            return dt.strftime("%H:%M:%S")

        return dt.strftime("%H:%M")
    except Exception:
        return time_str

def max_value_from_dicts(*dicts):
    values = []
    for d in dicts:
        values.extend([v for v in d.values() if v is not None])
    return max(values) if values else 0

def sum_value_from_dict(d):
    return sum([v for v in d.values() if v is not None])

def get_monitoring_insight(total_alerts, peak_request_rate, highest_latency):
    if total_alerts > 0:
        return {
            "level": "alert",
            "message": "Alert terdeteksi pada range waktu yang dipilih. Periksa korelasi antara request rate, throughput, dan alert timeline."
        }

    if peak_request_rate >= 100:
        return {
            "level": "warning",
            "message": "Terjadi peningkatan request rate, tetapi belum ada alert dari Snort pada range waktu yang dipilih."
        }

    if highest_latency >= 100:
        return {
            "level": "warning",
            "message": "Latency cukup tinggi pada range waktu yang dipilih. Periksa performa layanan IoT."
        }

    return {
        "level": "normal",
        "message": "Tidak ada indikasi anomali performa atau alert pada range waktu yang dipilih."
    }

def monitoring_data(request):
    range_value = request.GET.get("range", "-5m")

    range_map = {
    "-1m": "1m",
    "-5m": "5m",
    "-15m": "15m",
    "-30m": "30m",
    "-1h": "1h",
    }

    duration = range_map.get(range_value, "5m")

    # MQTT: REQUEST_RATE dihitung dari jumlah data temperature yang masuk
    mqtt_q = f"""
    SELECT SUM(request_count)
    FROM protocol_metrics
    WHERE time > now() - {duration} AND protocol='mqtt'
    GROUP BY time(10s) fill(0)
    """

    #MQTT : LATENCY pakai waktu publish sampai ACK publish diterima (latency_ms_float)
    mqtt_latency_q = f"""
    SELECT MEAN(latency_ms)
    FROM protocol_metrics
    WHERE time > now() - {duration} AND protocol='mqtt'
    GROUP BY time(10s) fill(0)
    """

    #MQTT : THROUGHPUT dihitung dari payload_size yang dikirim dalam response
    mqtt_throughput_q = f"""
    SELECT SUM(payload_size_bytes)
    FROM protocol_metrics
    WHERE time > now() - {duration} AND protocol='mqtt'
    GROUP BY time(10s) fill(0)
    """

    # REST API: REQUEST_RATE pakai request_count
    rest_q = f"""
    SELECT SUM(request_count)
    FROM protocol_metrics
    WHERE time > now() - {duration} AND protocol='rest'
    GROUP BY time(10s) fill(0)
    """

    # REST API : LATENCY pakai latency_ms_float
    rest_latency_q = f"""
    SELECT MEAN(latency_ms)
    FROM protocol_metrics
    WHERE time > now() - {duration} AND protocol='rest'
    GROUP BY time(10s) fill(0)
    """

    #REST API : THROUGHPUT dihitung dari payload_size yang dikirim dalam response
    rest_throughput_q = f"""
    SELECT SUM(payload_size_bytes)
    FROM protocol_metrics
    WHERE time > now() - {duration} AND protocol='rest'
    GROUP BY time(10s) fill(0)
    """

    # CoAP: REQUEST_RATE dari protocol_metrics
    coap_q = f"""
    SELECT SUM(request_count)
    FROM protocol_metrics
    WHERE time > now() - {duration} AND protocol='coap'
    GROUP BY time(10s) fill(0)
    """
    # CoAP : LATENCY pakai latency_ms_float
    coap_latency_q = f"""
    SELECT MEAN(latency_ms)
    FROM protocol_metrics
    WHERE time > now() - {duration} AND protocol='coap'
    GROUP BY time(10s) fill(0)
    """

    #CoAP : THROUGHPUT dihitung dari payload_size yang dikirim dalam response
    coap_throughput_q = f"""
    SELECT SUM(payload_size_bytes)
    FROM protocol_metrics
    WHERE time > now() - {duration} AND protocol='coap'
    GROUP BY time(10s) fill(0)
    """

    # gRPC: REQUEST_RATE dihitung dari jumlah data temperature yang masuk
    grpc_q = f"""
    SELECT SUM(request_count)
    FROM protocol_metrics
    WHERE time > now() - {duration} AND protocol='grpc'
    GROUP BY time(10s) fill(0)
    """
    # gRPC : LATENCY pakai latency_ms_float
    grpc_latency_q = f"""
    SELECT MEAN(latency_ms)
    FROM protocol_metrics
    WHERE time > now() - {duration} AND protocol='grpc'
    GROUP BY time(10s) fill(0)
    """

    # gRPC : THROUGHPUT dihitung dari payload_size yang dikirim dalam response
    grpc_throughput_q = f"""
    SELECT SUM(payload_size_bytes)
    FROM protocol_metrics
    WHERE time > now() - {duration} AND protocol='grpc'
    GROUP BY time(10s) fill(0)
    """

    # ALERT TIMELINE: jumlah alert dari Snort
    alert_timeline_q = f"""
    SELECT COUNT(msg)
    FROM snort_alerts
    WHERE time > now() - {duration}
    GROUP BY time(10s) fill(0)
    """

    # PARSE DATA UNTUK REQUEST_RATE
    mqtt_data = parse_influx_series(query_influx(mqtt_q))
    rest_data = parse_influx_series(query_influx(rest_q))
    coap_data = parse_influx_series(query_influx(coap_q))
    grpc_data = parse_influx_series(query_influx(grpc_q))
       
    # PARSE DATA UNTUK LATENCY
    mqtt_latency_data = parse_influx_series(query_influx(mqtt_latency_q))
    rest_latency_data = parse_influx_series(query_influx(rest_latency_q))
    coap_latency_data = parse_influx_series(query_influx(coap_latency_q))
    grpc_latency_data = parse_influx_series(query_influx(grpc_latency_q))

    # PARSE DATA UNTUK THROUGHPUT
    mqtt_throughput_data = parse_influx_series(query_influx(mqtt_throughput_q))
    rest_throughput_data = parse_influx_series(query_influx(rest_throughput_q))
    coap_throughput_data = parse_influx_series(query_influx(coap_throughput_q))
    grpc_throughput_data = parse_influx_series(query_influx(grpc_throughput_q))

    # PARSE DATA UNTUK ALERT TIMELINE
    alert_timeline_data = parse_influx_series(query_influx(alert_timeline_q))

    peak_request_rate = max_value_from_dicts(
    mqtt_data,
    rest_data,
    coap_data,
    grpc_data
    )

    highest_latency = max_value_from_dicts(
    mqtt_latency_data,
    rest_latency_data,
    coap_latency_data,
    grpc_latency_data
    )

    highest_throughput_bytes = max_value_from_dicts(
    mqtt_throughput_data,
    rest_throughput_data,
    coap_throughput_data,
    grpc_throughput_data
    )

    highest_throughput_kib = round(highest_throughput_bytes / 1024, 3)

    total_alerts = sum_value_from_dict(alert_timeline_data)

    monitoring_insight = get_monitoring_insight(
    total_alerts,
    peak_request_rate,
    highest_latency
    )

    all_times = sorted(
        set(mqtt_data.keys())
        | set(rest_data.keys())
        | set(coap_data.keys())
        | set(grpc_data.keys())
        | set(alert_timeline_data.keys())
    )

    labels = [format_time_label(t, duration) for t in all_times]

    data = {
        "labels": labels,

        "summary": {
        "peak_request_rate": int(peak_request_rate),
        "highest_latency": f"{float(highest_latency):.2f} ms",
        "highest_throughput": f"{highest_throughput_kib} KiB / 10s",
        "total_alerts": int(total_alerts),
    },

        "insight": monitoring_insight,

        "request_rate": {
            "mqtt": [mqtt_data.get(t, 0) for t in all_times],
            "rest": [rest_data.get(t, 0) for t in all_times],
            "coap": [coap_data.get(t, 0) for t in all_times],
            "grpc": [grpc_data.get(t, 0) for t in all_times],
        },

        "latency": {
            "mqtt": [mqtt_latency_data.get(t, 0) for t in all_times],
            "rest": [rest_latency_data.get(t, 0) for t in all_times],
            "coap": [coap_latency_data.get(t, 0) for t in all_times],
            "grpc": [grpc_latency_data.get(t, 0) for t in all_times], 
        },

        "throughput": {
            "mqtt": [round(mqtt_throughput_data.get(t, 0) / 1024, 3) for t in all_times],
            "rest": [round(rest_throughput_data.get(t, 0) / 1024, 3) for t in all_times],
            "coap": [round(coap_throughput_data.get(t, 0) / 1024, 3) for t in all_times],
            "grpc": [round(grpc_throughput_data.get(t, 0) / 1024, 3) for t in all_times],
        },

        "alert_timeline": [alert_timeline_data.get(t, 0) for t in all_times],
        
        "last_updated": (datetime.utcnow() + timedelta(hours=7)).strftime("%H:%M:%S"),

        "insight": monitoring_insight,
    }

    return JsonResponse(data)
    

def alert(request):
    return render(request, 'iotdashboard/alert.html')


def get_iot_protocol(dst_port, msg=""):
    """
    Mapping alert Snort ke protokol IoT berdasarkan destination port atau isi message.
    """
    dst_port = str(dst_port)
    msg_upper = str(msg).upper()

    if dst_port == "1883" or "MQTT" in msg_upper:
        return "MQTT"
    elif dst_port == "5000" or "REST" in msg_upper:
        return "REST API"
    elif dst_port == "5683" or "COAP" in msg_upper:
        return "CoAP"
    elif dst_port == "50051" or "GRPC" in msg_upper:
        return "gRPC"
    else:
        return "Unknown"


def get_log_severity(priority, msg=""):
    """
    Severity untuk tabel Recent Alert Logs.
    Ini tetap menilai 1 alert/log secara individual.
    Bagian ini masih boleh memakai Low/Medium/High/Critical
    karena hanya untuk label log, bukan Threat Activity chart.
    """
    msg_upper = str(msg).upper()

    if "FLOOD" in msg_upper or "DOS" in msg_upper:
        return "High"

    try:
        priority = int(priority)
    except:
        return "Low"

    if priority == 1:
        return "Critical"
    elif priority == 2:
        return "High"
    elif priority == 3:
        return "Medium"
    else:
        return "Low"


def get_range_minutes(selected_range):
    """
    Mengubah pilihan range menjadi durasi menit.
    """
    range_minutes = {
        "5m": 5,
        "15m": 15,
        "30m": 30,
        "1h": 60,
        "24h": 1440,
    }

    return range_minutes.get(selected_range, 30)


def get_threat_activity_level(alert_count_per_minute):
    """
    Threat Activity dihitung berdasarkan jumlah alert IDS per 1 menit.
    Level hanya Low, Medium, dan High.
    """
    if alert_count_per_minute == 0:
        return "No Activity"
    elif alert_count_per_minute <= 500:
        return "Low"
    elif alert_count_per_minute <= 1500:
        return "Medium"
    else:
        return "High"


telegram_cooldown_cache = {}
TELEGRAM_COOLDOWN_SECONDS = 300


def send_telegram_alert(protocol, activity_level, alert_count, alert_rate, selected_range):
    bot_token = os.getenv("TELEGRAM_BOT_TOKEN")
    chat_id = os.getenv("TELEGRAM_CHAT_ID")

    if not bot_token or not chat_id:
        return

    cooldown_key = f"{protocol}-{activity_level}"
    now = time.time()

    last_sent = telegram_cooldown_cache.get(cooldown_key, 0)

    if now - last_sent < TELEGRAM_COOLDOWN_SECONDS:
        return

    message = (
        f"🚨 *{activity_level} Threat Activity Detected*\n\n"
        f"Protocol: *{protocol}*\n"
        f"Alert Count: *{alert_count}*\n"
        f"Alert Rate: *{alert_rate:.2f} alert/min*\n"
        f"Range: *{selected_range}*\n\n"
        f"Possible flood/DoS activity detected by IDS."
    )

    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"

    payload = {
        "chat_id": chat_id,
        "text": message,
        "parse_mode": "Markdown",
    }

    try:
        response = requests.post(url, json=payload, timeout=5)
        if response.status_code == 200:
            telegram_cooldown_cache[cooldown_key] = now
        else:
            print("Telegram send failed:", response.text)
    except Exception as e:
        print("Telegram error:", e)


def format_time(influx_time):
    try:
        dt = datetime.fromisoformat(influx_time.replace("Z", "+00:00"))
        dt = dt + timedelta(hours=7)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except:
        return influx_time


def alert_data(request):
    allowed_ranges = {
        "5m": "5m",
        "15m": "15m",
        "30m": "30m",
        "1h": "1h",
        "24h": "24h",
    }

    protocol_labels = ["MQTT", "REST API", "CoAP", "gRPC"]

    selected_range = request.GET.get("range", "30m")

    if selected_range not in allowed_ranges:
        selected_range = "30m"

    should_notify = request.GET.get("notify") == "1"
    influx_range = allowed_ranges[selected_range]

    client = InfluxDBClient(
        host="influxdb",
        port=8086,
        database="iot_data"
    )

    # Total alert untuk summary card.
    total_query = f'''
        SELECT COUNT("msg") AS total
        FROM "snort_alerts"
        WHERE time > now() - {influx_range}
    '''

    # Detail alert untuk protocol cards, threat activity timeline, dan recent logs.
    log_query = f'''
        SELECT *
        FROM "snort_alerts"
        WHERE time > now() - {influx_range}
        ORDER BY time DESC
        LIMIT 100000
    '''

    total_result = client.query(total_query)
    total_points = list(total_result.get_points())

    if total_points:
        total_alerts = total_points[0].get("total", 0)
    else:
        total_alerts = 0

    log_result = client.query(log_query)
    points = list(log_result.get_points())

    protocol_counter = Counter()
    alert_logs = []
    active_dos_alerts = 0

    # Counter timeline per protocol.
    # Contoh:
    # {
    #   "MQTT": Counter({"2026-05-12T10:01:00+00:00": 120}),
    #   "REST API": Counter(...),
    # }
    protocol_timeline_counter = {
        protocol: Counter()
        for protocol in protocol_labels
    }

    for item in points:
        msg = item.get("msg", "").replace('"', '')
        dst_port = item.get("dst_port", "")
        src_ip = item.get("src_ip", "")
        priority = item.get("priority", "")
        influx_time = item.get("time", "")

        iot_protocol = get_iot_protocol(dst_port, msg)

        if iot_protocol not in protocol_labels:
            continue

        log_severity = get_log_severity(priority, msg)

        # Total per protocol untuk protocol alert cards.
        protocol_counter[iot_protocol] += 1

        # Total DoS/Flood alerts.
        if "flood" in msg.lower() or "dos" in msg.lower():
            active_dos_alerts += 1

        # Recent Alert Logs.
        alert_logs.append({
            "time": format_time(influx_time),
            "protocol": iot_protocol,
            "alert_type": msg,
            "severity": log_severity,
            "source_ip": src_ip,
            "destination_port": dst_port,
            "status": "Detected",
        })

        # Threat Activity per protocol.
        # Window fixed 1 menit.
        try:
            dt = datetime.fromisoformat(influx_time.replace("Z", "+00:00"))
            dt_window = dt.replace(second=0, microsecond=0)
            window_key = dt_window.isoformat()

            protocol_timeline_counter[iot_protocol][window_key] += 1

        except Exception:
            pass

    # =====================================================
    # Build Threat Activity per Protocol
    # =====================================================

    threat_activities = {}

    peak_threat_time = "-"
    peak_threat_count = 0
    peak_threat_activity = "-"
    peak_threat_protocol = "-"

    for protocol in protocol_labels:
        window_counter = protocol_timeline_counter[protocol]
        sorted_window_keys = sorted(window_counter.keys())

        points_data = []

        for window_key in sorted_window_keys:
            alert_count = window_counter.get(window_key, 0)
            activity_level = get_threat_activity_level(alert_count)

            try:
                dt = datetime.fromisoformat(window_key)
                dt_wib = dt + timedelta(hours=7)
                label_time = dt_wib.strftime("%H:%M")
            except Exception:
                label_time = window_key

            points_data.append({
                "x": label_time,
                "y": alert_count,
                "activity": activity_level,
            })

            # Most Peak Threat Time:
            # waktu dengan alert count per menit tertinggi dari semua protocol.
            if alert_count > peak_threat_count:
                peak_threat_count = alert_count
                peak_threat_time = label_time
                peak_threat_activity = activity_level
                peak_threat_protocol = protocol

        threat_activities[protocol] = {
            "points": points_data
        }

    if peak_threat_time != "-":
        most_peak_threat_time = f"{peak_threat_time}"
    else:
        most_peak_threat_time = "-"

    # =====================================================
    # Telegram Notification
    # =====================================================

    if should_notify:
        activity_rank = {
            "High": 3,
            "Medium": 2,
            "Low": 1,
            "No Activity": 0,
        }

        for protocol in protocol_labels:
            highest_protocol_activity = "No Activity"
            highest_protocol_count = 0

            for point in threat_activities[protocol]["points"]:
                activity_level = point.get("activity", "No Activity")
                alert_count = point.get("y", 0)

                if (
                    activity_rank.get(activity_level, 0)
                    > activity_rank.get(highest_protocol_activity, 0)
                ):
                    highest_protocol_activity = activity_level
                    highest_protocol_count = alert_count

            if highest_protocol_activity == "High":
                send_telegram_alert(
                    protocol=protocol,
                    activity_level=highest_protocol_activity,
                    alert_count=highest_protocol_count,
                    alert_rate=highest_protocol_count,
                    selected_range=selected_range
                )

    # =====================================================
    # Summary Cards
    # =====================================================

    if protocol_counter:
        most_targeted_protocol = protocol_counter.most_common(1)[0][0]
    else:
        most_targeted_protocol = "-"

    data = {
        "selected_range": selected_range,

        "summary_cards": {
            "total_alerts": total_alerts,
            "detected_dos_alerts": active_dos_alerts,
            "most_targeted_protocol": most_targeted_protocol,
            "most_peak_threat_time": most_peak_threat_time,
        },

        # Ini nanti dipakai untuk protocol alert cards, bukan chart bar.
        "alerts_by_protocol": {
            "labels": protocol_labels,
            "data": [
                protocol_counter.get("MQTT", 0),
                protocol_counter.get("REST API", 0),
                protocol_counter.get("CoAP", 0),
                protocol_counter.get("gRPC", 0),
            ],
            "items": {
                "MQTT": protocol_counter.get("MQTT", 0),
                "REST API": protocol_counter.get("REST API", 0),
                "CoAP": protocol_counter.get("CoAP", 0),
                "gRPC": protocol_counter.get("gRPC", 0),
            }
        },

        "threat_activities": threat_activities,

        "alert_logs": alert_logs[:10],
        "last_updated": (datetime.utcnow() + timedelta(hours=7)).strftime("%H:%M:%S"),
    }

    return JsonResponse(data)
    
def nodes(request):
    return render(request, 'iotdashboard/nodes.html')


def nodes_data(request):
    range_time = "5m"

    protocol_nodes = {
        "mqtt": {
            "entity": "NODE-MQTT",
            "type": "Client/Broker",
            "protocol": "MQTT",
            "alert_keyword": "MQTT",
        },
        "rest": {
            "entity": "NODE-REST",
            "type": "Service",
            "protocol": "REST API",
            "alert_keyword": "REST",
        },
        "coap": {
            "entity": "NODE-COAP",
            "type": "Service",
            "protocol": "CoAP",
            "alert_keyword": "CoAP",
        },
        "grpc": {
            "entity": "NODE-GRPC",
            "type": "Service",
            "protocol": "gRPC",
            "alert_keyword": "gRPC",
        },
    }

    node_list = []

    total_nodes = len(protocol_nodes)
    active_nodes = 0
    inactive_nodes = 0
    alert_nodes = 0

    # =========================
    # NODE TABLE DATA
    # =========================
    for proto_key, meta in protocol_nodes.items():

        # Request count dalam 5 menit terakhir
        q_request = f"""
        SELECT SUM(request_count)
        FROM protocol_metrics
        WHERE time > now() - {range_time}
        AND protocol = '{proto_key}'
        """

        request_result = query_influx(q_request)
        request_count = int(get_first_value(request_result, 0))

       # Avg temperature dan humidity dalam 5 menit terakhir
        q_sensor = f"""
        SELECT MEAN(temperature), MEAN(humidity)
        FROM protocol_metrics
        WHERE time > now() - {range_time}
        AND protocol = '{proto_key}'
        """

        sensor_result = query_influx(q_sensor)

        try:
            values = sensor_result["results"][0]["series"][0]["values"][0]
            avg_temp = values[1]
            avg_humidity = values[2]
        except Exception:
            avg_temp = None
            avg_humidity = None

        if avg_temp is None:
            avg_temp_display = "-"
        else:
            avg_temp_display = f"{float(avg_temp):.2f} °C"

        if avg_humidity is None:
            avg_humidity_display = "-"
        else:
            avg_humidity_display = f"{float(avg_humidity):.2f} %"

        # Last seen
        q_last_seen = f"""
        SELECT LAST(request_count)
        FROM protocol_metrics
        WHERE protocol = '{proto_key}'
        """

        last_seen_result = query_influx(q_last_seen)

        try:
            last_time_raw = last_seen_result["results"][0]["series"][0]["values"][0][0]
            last_seen_raw = format_influx_time(last_time_raw)
        except Exception:
            last_seen_raw = "-"

        if request_count == 0:
            last_seen = "No recent data"
        else:
            last_seen = last_seen_raw

        # Alert count per protokol
        keyword = meta["alert_keyword"]

        q_alert = f"""
        SELECT COUNT(msg)
        FROM snort_alerts
        WHERE time > now() - {range_time}
        AND msg =~ /{keyword}/
        """

        alert_result = query_influx(q_alert)
        alert_count = int(get_first_value(alert_result, 0))

        # Status logic
        if alert_count > 0:
            status = "Alert"
            alert_nodes += 1
            active_nodes += 1
        elif request_count > 0:
            status = "Active"
            active_nodes += 1
        else:
            status = "Inactive"
            inactive_nodes += 1

        node_list.append({
            "entity": meta["entity"],
            "type": meta["type"],
            "protocol": meta["protocol"],
            "status": status,
            "last_seen": last_seen,
            "avg_temperature": avg_temp_display,
            "avg_humidity": avg_humidity_display,
            "alerts": alert_count,
        })

    # =========================
    # TELEMETRY TREND CHART
    # =========================
    temperature_series = {}
    humidity_series = {}

    for proto_key in protocol_nodes.keys():
        q_temperature_trend = f"""
        SELECT MEAN(temperature)
        FROM protocol_metrics
        WHERE time > now() - {range_time}
        AND protocol = '{proto_key}'
        GROUP BY time(10s) fill(null)
        """

        q_humidity_trend = f"""
        SELECT MEAN(humidity)
        FROM protocol_metrics
        WHERE time > now() - {range_time}
        AND protocol = '{proto_key}'
        GROUP BY time(10s) fill(null)
        """

        temperature_series[proto_key] = parse_influx_series(
            query_influx(q_temperature_trend)
        )

        humidity_series[proto_key] = parse_influx_series(
            query_influx(q_humidity_trend)
        )

    all_telemetry_times = sorted(
        set(temperature_series["mqtt"].keys())
        | set(temperature_series["rest"].keys())
        | set(temperature_series["coap"].keys())
        | set(temperature_series["grpc"].keys())
        | set(humidity_series["mqtt"].keys())
        | set(humidity_series["rest"].keys())
        | set(humidity_series["coap"].keys())
        | set(humidity_series["grpc"].keys())
    )

    telemetry_labels = [format_time_label(t, "5m") for t in all_telemetry_times]

    data = {
        "summary_cards": {
            "total_nodes": total_nodes,
            "active_nodes": active_nodes,
            "inactive_nodes": inactive_nodes,
            "alert_nodes": alert_nodes,
        },
        "node_list": node_list,
        "telemetry_trend": {
            "labels": telemetry_labels,
            "temperature": {
                "mqtt": [temperature_series["mqtt"].get(t, None) for t in all_telemetry_times],
                "rest": [temperature_series["rest"].get(t, None) for t in all_telemetry_times],
                "coap": [temperature_series["coap"].get(t, None) for t in all_telemetry_times],
                "grpc": [temperature_series["grpc"].get(t, None) for t in all_telemetry_times],
            },
            "humidity": {
                "mqtt": [humidity_series["mqtt"].get(t, None) for t in all_telemetry_times],
                "rest": [humidity_series["rest"].get(t, None) for t in all_telemetry_times],
                "coap": [humidity_series["coap"].get(t, None) for t in all_telemetry_times],
                "grpc": [humidity_series["grpc"].get(t, None) for t in all_telemetry_times],
            },
        },
        "last_updated": (datetime.utcnow() + timedelta(hours=7)).strftime("%H:%M:%S"),
        "data_range": "Last 5 minutes",
    }

    return JsonResponse(data)

def summary(request):
    return render(request, 'iotdashboard/summary.html')


def get_summary_range_seconds(selected_range):
    range_seconds = {
        "5m": 5 * 60,
        "15m": 15 * 60,
        "30m": 30 * 60,
        "1h": 60 * 60,
        "24h": 24 * 60 * 60,
    }

    return range_seconds.get(selected_range, 30 * 60)


def get_summary_value(query, default=0):
    result = query_influx(query)

    try:
        value = result["results"][0]["series"][0]["values"][0][1]
        return value if value is not None else default
    except Exception:
        return default


def get_grouped_tag_values(query, tag_name):
    result = query_influx(query)

    try:
        series = result["results"][0].get("series", [])
    except Exception:
        return []

    values = []

    for item in series:
        tags = item.get("tags", {})
        tag_value = tags.get(tag_name)

        if tag_value:
            values.append(tag_value)

    return values


def summary_data(request):
    allowed_ranges = {
        "5m": "5m",
        "15m": "15m",
        "30m": "30m",
        "1h": "1h",
        "24h": "24h",
    }

    selected_range = request.GET.get("range", "30m")

    if selected_range not in allowed_ranges:
        selected_range = "30m"

    influx_range = allowed_ranges[selected_range]
    range_seconds = get_summary_range_seconds(selected_range)

    protocols = [
        {
            "key": "mqtt",
            "name": "MQTT",
            "port": "1883",
            "alert_keyword": "MQTT",
        },
        {
            "key": "rest",
            "name": "REST API",
            "port": "5000",
            "alert_keyword": "REST",
        },
        {
            "key": "coap",
            "name": "CoAP",
            "port": "5683",
            "alert_keyword": "CoAP",
        },
        {
            "key": "grpc",
            "name": "gRPC",
            "port": "50051",
            "alert_keyword": "gRPC",
        },
    ]

    summary_rows = []

    total_normal_all = 0
    total_attack_all = 0
    total_packet_all = 0
    total_payload_all = 0

    for proto in protocols:
        proto_key = proto["key"]
        proto_name = proto["name"]
        proto_port = proto["port"]
        alert_keyword = proto["alert_keyword"]

        # Jumlah traffic normal dari protocol_metrics
        q_normal = f"""
        SELECT SUM(request_count)
        FROM protocol_metrics
        WHERE time > now() - {influx_range}
        AND protocol = '{proto_key}'
        AND traffic_type = 'normal'
        """

        normal_count = int(get_summary_value(q_normal, 0))

        # Jumlah traffic attack dari protocol_metrics
        q_attack = f"""
        SELECT SUM(request_count)
        FROM protocol_metrics
        WHERE time > now() - {influx_range}
        AND protocol = '{proto_key}'
        AND traffic_type = 'attack'
        """

        attack_count = int(get_summary_value(q_attack, 0))

        total_count = normal_count + attack_count

        # Average latency per protocol
        q_latency = f"""
        SELECT MEAN(latency_ms)
        FROM protocol_metrics
        WHERE time > now() - {influx_range}
        AND protocol = '{proto_key}'
        """

        avg_latency = float(get_summary_value(q_latency, 0))

        # Total payload untuk hitung throughput
        q_payload = f"""
        SELECT SUM(payload_size_bytes)
        FROM protocol_metrics
        WHERE time > now() - {influx_range}
        AND protocol = '{proto_key}'
        """

        total_payload_bytes = float(get_summary_value(q_payload, 0))

        # Throughput KiB/s = total payload bytes / durasi detik / 1024
        avg_throughput_kibps = (total_payload_bytes / range_seconds) / 1024 if range_seconds > 0 else 0

        # Source/client dari protocol_metrics
        q_sources = f"""
        SELECT COUNT(request_count)
        FROM protocol_metrics
        WHERE time > now() - {influx_range}
        AND protocol = '{proto_key}'
        GROUP BY src
        """

        sources = get_grouped_tag_values(q_sources, "src")

        # Source IP dari snort_alerts berdasarkan keyword alert
        q_alert_sources = f"""
        SELECT COUNT(msg)
        FROM snort_alerts
        WHERE time > now() - {influx_range}
        AND msg =~ /{alert_keyword}/
        GROUP BY src_ip
        """

        alert_sources = get_grouped_tag_values(q_alert_sources, "src_ip")

        combined_sources = []

        for source in sources:
            if source not in combined_sources:
                combined_sources.append(source)

        for source_ip in alert_sources:
            if source_ip not in combined_sources:
                combined_sources.append(source_ip)

        source_display = ", ".join(combined_sources) if combined_sources else "-"

        summary_rows.append({
            "protocol": proto_name,
            "port": proto_port,
            "normal_packet": normal_count,
            "attack_packet": attack_count,
            "total_packet": total_count,
            "avg_latency": f"{avg_latency:.2f} ms",
            "avg_throughput": f"{avg_throughput_kibps:.3f} KiB/s",
            "source_ip": source_display,
        })

        total_normal_all += normal_count
        total_attack_all += attack_count
        total_packet_all += total_count
        total_payload_all += total_payload_bytes

    avg_latency_all_query = f"""
    SELECT MEAN(latency_ms)
    FROM protocol_metrics
    WHERE time > now() - {influx_range}
    """

    avg_latency_all = float(get_summary_value(avg_latency_all_query, 0))
    avg_throughput_all = (total_payload_all / range_seconds) / 1024 if range_seconds > 0 else 0

    data = {
        "selected_range": selected_range,
        "summary_cards": {
            "normal_packet": total_normal_all,
            "attack_packet": total_attack_all,
            "total_packet": total_packet_all,
            "avg_latency": f"{avg_latency_all:.2f} ms",
            "avg_throughput": f"{avg_throughput_all:.3f} KiB/s",
        },
        "summary_rows": summary_rows,
        "last_updated": (datetime.utcnow() + timedelta(hours=7)).strftime("%H:%M:%S"),
    }

    return JsonResponse(data)

def grafana(request):
    context = {
        "grafana_url": f"{settings.GRAFANA_URL}/d/ad57tzq/tes-django?orgId=1&from=now-5m&to=now&timezone=browser"
    }
    
    return render(request, 'iotdashboard/grafana.html', context)

def dashboard(request):
    return render(request, 'iotdashboard/dashboard.html')


def maintenance(request):
    return render(request, 'iotdashboard/maintenance.html')

@require_POST
def maintenance_clear_protocol_metrics(request):
    try:
        q = 'DROP MEASUREMENT "protocol_metrics"'
        query_influx(q)

        return JsonResponse({
            "success": True,
            "message": "Protocol metrics berhasil dihapus dari InfluxDB."
        })

    except Exception as e:
        return JsonResponse({
            "success": False,
            "message": f"Gagal menghapus protocol metrics: {str(e)}"
        }, status=500)


@require_POST
def maintenance_clear_snort_alerts(request):
    try:
        q = 'DROP MEASUREMENT "snort_alerts"'
        query_influx(q)

        return JsonResponse({
            "success": True,
            "message": "Snort alerts berhasil dihapus dari InfluxDB."
        })

    except Exception as e:
        return JsonResponse({
            "success": False,
            "message": f"Gagal menghapus snort alerts: {str(e)}"
        }, status=500)