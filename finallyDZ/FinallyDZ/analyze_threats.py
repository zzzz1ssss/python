import json
from pathlib import Path
import matplotlib.pyplot as plt
import pandas as pd
import os
import requests
from dotenv import load_dotenv
import argparse
import logging
import sys
import ipaddress

load_dotenv()

# ==========================================
# БЛОК Б: ЛОГИРОВАНИЕ (Вместо print)
# ==========================================
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("app.log", encoding="utf-8"),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")

# ==========================================
# БЛОК Б: ЧТЕНИЕ КОНФИГА ИЗ ФАЙЛА
# ==========================================
def load_config():
    config = {
        "CVSS_THRESHOLD": 7.0, "VT_MALICIOUS_THRESHOLD": 2,
        "DNS_QUERY_THRESHOLD": 3, "SURICATA_HIGH_SEVERITY": [1, 2]
    }
    if Path("config.json").exists():
        try:
            with open("config.json", "r", encoding="utf-8") as f:
                config.update(json.load(f))
                logger.info("Конфигурация успешно загружена из config.json")
        except Exception as e:
            logger.error(f"Ошибка чтения config.json: {e}. Используются дефолтные значения.")
    return config

# ==========================================
# ЗАГРУЗКА ДАННЫХ (С обработкой ошибок)
# ==========================================
def load_json_file(path, source_name):
    if not path or not Path(path).exists():
        logger.warning(f"Файл {source_name} не найден: {path}. Источник пропущен.")
        return None
    try:
        with open(path, "r", encoding="utf-8") as file:
            return json.load(file)
    except json.JSONDecodeError as e:
        logger.error(f"Ошибка парсинга JSON в {source_name}: {e}")
        return None

def load_suricata_jsonl(path):
    events = []
    if not Path(path).exists():
        logger.warning(f"Файл Suricata не найден: {path}")
        return events
    try:
        with open(path, "r", encoding="utf-8") as file:
            for line_number, line in enumerate(file, start=1):
                line = line.strip()
                if not line: continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError as error:
                    logger.warning(f"Ошибка JSON в строке {line_number} Suricata: {error}")
    except Exception as e:
        logger.error(f"Критическая ошибка чтения Suricata: {e}")
    return events

# ==========================================
# АНАЛИЗ ДАННЫХ (Ваша логика)
# ==========================================
def analyze_vulners(data, cvss_threshold):
    findings = []
    if not data: return findings
    try:
        documents = data["data"]["search"]["documents"]
    except (KeyError, TypeError):
        logger.error("Неверная структура файла Vulners.")
        return findings

    for vuln in documents:
        vuln_id = vuln.get("id", "Unknown")
        title = vuln.get("title", "Без названия")
        cvss_data = vuln.get("cvss", {})
        score = float(cvss_data.get("score", 0) if isinstance(cvss_data, dict) else cvss_data)

        if score >= cvss_threshold:
            findings.append({
                "source": "Vulners", "severity": "high" if score >= 9.0 else "medium",
                "indicator": vuln_id, "details": title, "score": score
            })
            logger.info(f"[VULNERS] Найдена уязвимость: {vuln_id}, CVSS: {score}")
    return findings

def analyze_virustotal(data, vt_threshold):
    findings = []
    if not data: return findings
    try:
        attributes = data["data"]["attributes"]
        stats = attributes["last_analysis_stats"]
    except (KeyError, TypeError):
        logger.error("Неверная структура файла VirusTotal.")
        return findings

    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    indicator = attributes.get("ip", data["data"].get("id", "Unknown"))
    object_type = data["data"].get("type", "unknown")

    if malicious > vt_threshold or suspicious > 0:
        severity = "high" if malicious > vt_threshold else "medium"
        findings.append({
            "source": "VirusTotal", "severity": severity, "indicator": indicator,
            "details": f"Тип: {object_type}; Malicious: {malicious}; Suspicious: {suspicious}",
            "score": malicious
        })
        logger.info(f"[VIRUSTOTAL] Подозрительный объект: {indicator}")
    return findings

def analyze_suricata(events, dns_threshold, high_severity_list):
    findings = []
    if not events: return findings
    df = pd.DataFrame(events)

    if "src_ip" in df.columns:
        dns_events = df[(df.get("event_type", pd.Series(dtype=object)) == "dns") | (df.get("dest_port", pd.Series(dtype=object)).astype(str) == "53")]
        if not dns_events.empty:
            counts = dns_events.groupby("src_ip").size().sort_values(ascending=False)
            for src_ip, count in counts.items():
                if count >= dns_threshold:
                    findings.append({
                        "source": "Suricata", "severity": "medium", "indicator": str(src_ip),
                        "details": f"Обнаружено DNS-событий: {int(count)}", "score": int(count)
                    })

    for event in events:
        if event.get("event_type") != "alert": continue
        alert = event.get("alert", {})
        if not isinstance(alert, dict): continue
        try: severity = int(alert.get("severity"))
        except (TypeError, ValueError): continue

        if severity in high_severity_list:
            findings.append({
                "source": "Suricata", "severity": "high" if severity == 1 else "medium",
                "indicator": str(event.get("src_ip", "неизвестный IP")),
                "details": str(alert.get("signature", "Срабатывание Suricata")), "score": severity
            })
    return findings

# ==========================================
# БЛОК А: ФОРМУЛА РИСКА И КОРРЕЛЯЦИЯ
# ==========================================
def calculate_risk_score(cvss=0, vt_malicious=0, event_count=0):
    """Формула оценки риска (нормализация и веса)"""
    norm_cvss = min(cvss / 10.0, 1.0)
    norm_vt = min(vt_malicious / 15.0, 1.0)
    norm_events = min(event_count / 50.0, 1.0)
    return round(0.4 * norm_cvss + 0.3 * norm_vt + 0.3 * norm_events, 2)

def get_risk_level(score):
    if score >= 0.75: return "critical"
    if score >= 0.50: return "high"
    if score >= 0.25: return "medium"
    return "low"

def correlate_and_assess(findings):
    """Сопоставляет IP из Suricata с данными VirusTotal (Блок А)"""
    vt_ip_scores = {f["indicator"]: f["score"] for f in findings if f["source"] == "VirusTotal"}
    
    for f in findings:
        # Корреляция
        if f["source"] == "Suricata" and f["indicator"] in vt_ip_scores:
            f["vt_malicious"] = vt_ip_scores[f["indicator"]]
            logger.info(f"Корреляция: IP {f['indicator']} подтвержден в VirusTotal")
        else:
            f["vt_malicious"] = 0
            
        # Расчет риска
        cvss = f["score"] if f["source"] == "Vulners" else 0
        events = f["score"] if f["source"] == "Suricata" else 0
        
        f["risk_score"] = calculate_risk_score(cvss, f["vt_malicious"], events)
        f["risk_level"] = get_risk_level(f["risk_score"])
        
    return findings

# ==========================================
# РЕАГИРОВАНИЕ (БЛОК А)
# ==========================================
def respond_to_threats(findings):
    logger.info("=" * 55 + " РЕАГИРОВАНИЕ НА УГРОЗЫ " + "=" * 55)
    blocked_ips = set()
    notifications = []

    if not findings:
        logger.info("Угроз не обнаружено.")
        return notifications

    for threat in findings:
        risk_level = threat.get("risk_level", "low")
        indicator = threat["indicator"]
        
        if risk_level == "critical":
            logger.critical(f"[CRITICAL] Угроза: {indicator} (Score: {threat['risk_score']})")
            try:
                ipaddress.ip_address(indicator)
                blocked_ips.add(indicator)
                logger.info(f"[ACTION] ИМИТАЦИЯ БЛОКИРОВКИ IP: {indicator}")
            except ValueError: pass
        elif risk_level == "high":
            logger.warning(f"[HIGH] Угроза: {indicator}. Отправка уведомления.")
        elif risk_level == "medium":
            logger.info(f"[MEDIUM] Подозрение: {indicator}. Запись в журнал.")
            
        notifications.append({"source": threat["source"], "indicator": indicator, "risk_level": risk_level})
        
    logger.info(f"Итог: Заблокировано IP (имитация) - {len(blocked_ips)}")
    return notifications

# ==========================================
# TELEGRAM (ВАША ЛОГИКА)
# ==========================================
def send_telegram_message(message):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        logger.warning("Telegram не настроен.")
        return

    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    try:
        response = requests.post(url, json={"chat_id": TELEGRAM_CHAT_ID, "text": message[:4000]}, timeout=15)
        response.raise_for_status()
        logger.info("Сообщение успешно отправлено в Telegram.")
    except Exception as error:
        logger.error(f"Ошибка отправки в Telegram: {error}")

# ==========================================
# БЛОК Б: CLI АРГУМЕНТЫ
# ==========================================
def parse_args():
    parser = argparse.ArgumentParser(description="Мониторинг угроз")
    parser.add_argument("--cvss-threshold", type=float, help="Порог CVSS")
    parser.add_argument("--format", type=str, choices=["json", "csv"], default="json")
    return parser.parse_args()

# ==========================================
# MAIN
# ==========================================
def main():
    args = parse_args()
    config = load_config()
    
    if args.cvss_threshold is not None:
        config["CVSS_THRESHOLD"] = args.cvss_threshold

    BASE_DIR = Path(__file__).resolve().parent
    VULNERS_INPUT = BASE_DIR / "vulners_reports" / "vulners_example.json"
    VIRUSTOTAL_INPUT = BASE_DIR / "files_for_virustotal" / "reports" / "report_example.json"
    SURICATA_INPUT = BASE_DIR / "suricata_logs" / "suricata_eve_sample.json"
    
    OUTPUT_DIR = BASE_DIR / "main_report"
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH = OUTPUT_DIR / "main_report"

    logger.info("[INFO] Загрузка данных...")
    findings = []
    findings.extend(analyze_vulners(load_json_file(VULNERS_INPUT, "Vulners"), config["CVSS_THRESHOLD"]))
    findings.extend(analyze_virustotal(load_json_file(VIRUSTOTAL_INPUT, "VirusTotal"), config["VT_MALICIOUS_THRESHOLD"]))
    findings.extend(analyze_suricata(load_suricata_jsonl(SURICATA_INPUT), config["DNS_QUERY_THRESHOLD"], config["SURICATA_HIGH_SEVERITY"]))

    # Блок А: Корреляция и расчет риска
    findings = correlate_and_assess(findings)
    respond_to_threats(findings)

    columns = ["source", "severity", "indicator", "details", "score", "risk_score", "risk_level"]
    result = pd.DataFrame(findings, columns=columns)

    # Сохранение отчета
    if args.format == "csv":
        result.to_csv(f"{OUTPUT_PATH}.csv", index=False, encoding="utf-8-sig")
    else:
        result.to_json(f"{OUTPUT_PATH}.json", orient="records", force_ascii=False, indent=4)

    if not result.empty:
        # График 1 (Базовый)
        plt.figure(figsize=(9, 5))
        result["source"].value_counts().plot(kind="bar", title="Количество угроз по источникам")
        plt.tight_layout()
        plt.savefig(OUTPUT_DIR / "threat_statistics.png", dpi=300)
        plt.close()

        # График 2 (Блок А - Уровни риска)
        plt.figure(figsize=(8, 6))
        result["risk_level"].value_counts().plot(kind="pie", autopct="%1.1f%%", title="Распределение по уровням риска")
        plt.ylabel("")
        plt.tight_layout()
        plt.savefig(OUTPUT_DIR / "risk_levels.png", dpi=300)
        plt.close()

        # Формирование текста для Telegram
        report_lines = ["🔐 РЕЗУЛЬТАТ АНАЛИЗА", f"⚠️ Всего угроз: {len(result)}"]
        for idx, row in result.iterrows():
            report_lines.append(f"{idx+1}. {row['source']} | {row['risk_level'].upper()} | {row['indicator']}")
        
        send_telegram_message("\n".join(report_lines))
    else:
        logger.info("Угроз не обнаружено.")

if __name__ == "__main__":
    main()