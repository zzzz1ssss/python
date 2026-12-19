import json
from pathlib import Path
import matplotlib.pyplot as plt
import pandas as pd
import os
import requests
from contextlib import redirect_stdout
from dotenv import load_dotenv
load_dotenv()


CVSS_THRESHOLD = 7.0
VT_MALICIOUS_THRESHOLD = 2
DNS_QUERY_THRESHOLD = 3
SURICATA_HIGH_SEVERITY = {1, 2}
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")


def load_virustotal_json(path):
    """Загружает JSON-файл VirusTotal."""
    if not path or not Path(path).exists():
        print(f"[INFO] Файл не найден, источник пропущен: {path}")
        return None
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def load_vulners_json(path):
    """Загружает JSON-файл Vulners."""
    if not path or not Path(path).exists():
        print(f"[INFO] Файл не найден, источник пропущен: {path}")
        return None
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def load_suricata_jsonl(path):
    """Загружает EVE JSON: по одному JSON-объекту на строку."""
    events = []
    if not Path(path).exists():
        print(f"[INFO] Файл Suricata не найден: {path}")
        return events

    with open(path, "r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError as error:
                print(f"[WARNING] Ошибка JSON в строке {line_number}: {error}")
    return events


def walk_dicts(value):
    """Рекурсивно возвращает все словари внутри JSON."""
    if isinstance(value, dict):
        yield value
        for nested in value.values():
            yield from walk_dicts(nested)
    elif isinstance(value, list):
        for item in value:
            yield from walk_dicts(item)


def first_value(mapping, keys):
    """Возвращает первое найденное непустое значение по списку ключей."""
    for key in keys:
        value = mapping.get(key)
        if value is not None and value != "":
            return value
    return None


def analyze_vulners(data):
    findings = []

    if not data:
        return findings

    try:
        documents = data["data"]["search"]["documents"]
    except (KeyError, TypeError):
        print("[WARNING] Неверная структура файла Vulners.")
        return findings

    for vuln in documents:

        vuln_id = vuln.get("id", "Unknown")
        title = vuln.get("title", "Без названия")

        cvss_data = vuln.get("cvss", {})

        if isinstance(cvss_data, dict):
            score = cvss_data.get("score", 0)
        else:
            score = cvss_data

        try:
            score = float(score)
        except (ValueError, TypeError):
            continue

        if score >= CVSS_THRESHOLD:

            findings.append({
                "source": "Vulners",
                "severity": "high" if score >= 9.0 else "medium",
                "indicator": vuln_id,
                "details": title,
                "score": score
            })

            print(
                f"[VULNERS] Найдена уязвимость: "
                f"{vuln_id}, CVSS: {score}"
            )

    return findings


def analyze_virustotal(data):
    findings = []

    if not data:
        return findings

    try:
        vt_data = data["data"]
        attributes = vt_data["attributes"]

        stats = attributes["last_analysis_stats"]

    except (KeyError, TypeError):
        print("[WARNING] Неверная структура файла VirusTotal.")
        return findings

    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))

    indicator = attributes.get(
        "ip",
        vt_data.get("id", "Unknown")
    )

    object_type = vt_data.get("type", "unknown")

    if (
        malicious > VT_MALICIOUS_THRESHOLD
        or suspicious > 0
    ):

        severity = (
            "high"
            if malicious > VT_MALICIOUS_THRESHOLD
            else "medium"
        )

        findings.append({
            "source": "VirusTotal",
            "severity": severity,
            "indicator": indicator,
            "details": (
                f"Тип объекта: {object_type}; "
                f"Вредоносных обнаружений: {malicious}; "
                f"Подозрительных: {suspicious}"
            ),
            "score": malicious
        })

        print(
            f"[VIRUSTOTAL] Подозрительный объект: {indicator}"
        )

    else:
        print("[VIRUSTOTAL] Подозрительных объектов не найдено.")

    return findings


def analyze_suricata(events):
    findings = []

    if not events:
        return findings

    df = pd.DataFrame(events)

    # 1. Частые DNS-запросы от одного источника.
    if "src_ip" in df.columns:
        dns_events = df[
            (df.get("event_type", pd.Series(index=df.index, dtype="object")) == "dns")
            | (
                df.get("dest_port", pd.Series(index=df.index, dtype="object"))
                .astype(str) == "53"
            )
        ]

        if not dns_events.empty:
            counts = dns_events.groupby("src_ip").size().sort_values(ascending=False)
            for src_ip, count in counts.items():
                if count >= DNS_QUERY_THRESHOLD:
                    findings.append({
                        "source": "Suricata",
                        "severity": "medium",
                        "indicator": str(src_ip),
                        "details": f"Обнаружено DNS-событий: {int(count)}",
                        "score": int(count)
                    })

    # 2. События alert с высоким приоритетом.
    for event in events:
        if event.get("event_type") != "alert":
            continue

        alert = event.get("alert", {})
        if not isinstance(alert, dict):
            continue

        try:
            severity = int(alert.get("severity"))
        except (TypeError, ValueError):
            continue

        if severity in SURICATA_HIGH_SEVERITY:
            findings.append({
                "source": "Suricata",
                "severity": "high" if severity == 1 else "medium",
                "indicator": str(event.get("src_ip", "неизвестный IP")),
                "details": str(alert.get("signature", "Срабатывание Suricata")),
                "score": severity
            })

    return findings


def respond_to_threats(findings):
    """
    Реагирование на обнаруженные угрозы.
    Блокировка только имитируется.
    """

    print("\n" + "=" * 55)
    print("РЕАГИРОВАНИЕ НА УГРОЗЫ")
    print("=" * 55)

    blocked_ips = set()
    notifications = []

    if not findings:
        print("[INFO] Угроз не обнаружено. Реагирование не требуется.")
        return

    for threat in findings:

        source = threat["source"]
        severity = threat["severity"]
        indicator = threat["indicator"]
        details = threat["details"]
        score = threat["score"]

        print("\n[THREAT DETECTED]")
        print(f"Источник: {source}")
        print(f"Объект: {indicator}")
        print(f"Описание: {details}")

        # ==================================
        # VULNERS
        # ==================================

        if source == "Vulners":

            if score >= 9.0:
                print("[CRITICAL] Обнаружена критическая уязвимость!")
                print("[ACTION] Необходимо срочно установить обновление.")

            else:
                print("[WARNING] Обнаружена опасная уязвимость.")
                print("[ACTION] Рекомендуется установить исправление.")

        # ==================================
        # VIRUSTOTAL
        # ==================================

        elif source == "VirusTotal":

            if severity == "high":
                print("[CRITICAL] Обнаружен вредоносный объект!")
                print(f"[ACTION] Имитация блокировки объекта: {indicator}")

            else:
                print("[WARNING] Обнаружен подозрительный объект.")
                print("[ACTION] Объект отправлен на дополнительную проверку.")

        # ==================================
        # SURICATA
        # ==================================

        elif source == "Suricata":

            if severity == "high":

                print("[CRITICAL] Обнаружена серьёзная сетевая угроза!")

                # Проверяем, похож ли индикатор на IP-адрес
                import ipaddress

                try:
                    ipaddress.ip_address(indicator)

                    if indicator not in blocked_ips:
                        blocked_ips.add(indicator)

                        print(f"[ACTION] ИМИТАЦИЯ БЛОКИРОВКИ IP: {indicator}")

                except ValueError:
                    print("[INFO] Индикатор не является IP-адресом.")

            else:
                print("[WARNING] Обнаружена подозрительная сетевая активность.")

                if "DNS-событий" in details:
                    import ipaddress

                    try:
                        ipaddress.ip_address(indicator)

                        if indicator not in blocked_ips:
                            blocked_ips.add(indicator)

                            print(
                                f"[ACTION] ИМИТАЦИЯ БЛОКИРОВКИ IP: {indicator}"
                            )

                    except ValueError:
                        pass

        notifications.append({
            "source": source,
            "indicator": indicator,
            "severity": severity,
            "action": "Обработано"
        })

    # ==================================
    # ИТОГИ РЕАГИРОВАНИЯ
    # ==================================

    print("\n" + "=" * 55)
    print("ИТОГИ РЕАГИРОВАНИЯ")
    print("=" * 55)

    print(f"Обработано угроз: {len(notifications)}")
    print(f"IP-адресов для имитации блокировки: {len(blocked_ips)}")

    if blocked_ips:
        print("\nЗаблокированные (имитация) IP:")
        for ip in sorted(blocked_ips):
            print(f" - {ip}")

    print("\n[INFO] Реальная блокировка сетевого трафика не выполнялась.")


def send_telegram_message(message):
    """Отправляет текстовое сообщение в Telegram."""

    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        raise ValueError("[ERROR] Некорректные настройки Telegram!")

    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"

    # Telegram ограничивает длину сообщения 4096 символами.
    max_length = 4000

    chunks = []
    while message:
        if len(message) <= max_length:
            chunks.append(message)
            break

        split_pos = message.rfind("\n", 0, max_length)

        if split_pos <= 0:
            split_pos = max_length

        chunks.append(message[:split_pos])
        message = message[split_pos:].lstrip("\n")

    for chunk in chunks:
        response = requests.post(
            url,
            json={
                "chat_id": TELEGRAM_CHAT_ID,
                "text": chunk
            },
            timeout=15
        )

        response.raise_for_status()

        data = response.json()

        if not data.get("ok"):
            raise RuntimeError(f"Ошибка Telegram API: {data}")


def main(): 

    # ==========================================
    # ПУТИ К ВХОДНЫМ JSON-ФАЙЛАМ
    # ==========================================

    BASE_DIR = Path(__file__).resolve().parent

    VULNERS_INPUT = BASE_DIR / "vulners_reports" / "vulners_example.json"

    VIRUSTOTAL_INPUT = (
    BASE_DIR / "files_for_virustotal" / "reports" / "report_example.json"
    )

    SURICATA_INPUT = (
    BASE_DIR / "suricata_logs" / "suricata_eve_sample.json"
    )

    OUTPUT_PATH = BASE_DIR / "main_report" / "main_report"

    # Папка и имя выходных отчётов
    OUTPUT_PATH = BASE_DIR / "main_report" / "main_report"

    # ==========================================
    # ЗАГРУЗКА ДАННЫХ
    # ==========================================

    print("[INFO] Загрузка данных...")

    vulners_data = load_vulners_json(VULNERS_INPUT)

    vt_data = load_virustotal_json(VIRUSTOTAL_INPUT)

    suricata_events = load_suricata_jsonl(SURICATA_INPUT)

    # ==========================================
    # АНАЛИЗ ДАННЫХ
    # ==========================================

    print("[INFO] Анализ Vulners...")
    findings = analyze_vulners(vulners_data)

    print("[INFO] Анализ VirusTotal...")
    findings.extend(analyze_virustotal(vt_data))

    print("[INFO] Анализ Suricata...")
    findings.extend(analyze_suricata(suricata_events))

    respond_to_threats(findings)

    # ==========================================
    # ФОРМИРОВАНИЕ ОТЧЁТА
    # ==========================================

    columns = [
        "source",
        "severity",
        "indicator",
        "details",
        "score"
    ]

    result = pd.DataFrame(findings, columns=columns)


    # Создаём папку для отчётов, если её нет
    output_dir = Path(OUTPUT_PATH).parent
    output_dir.mkdir(parents=True, exist_ok=True)

    json_path = f"{OUTPUT_PATH}.json"
    csv_path = f"{OUTPUT_PATH}.csv"

    result.to_json(
        json_path,
        orient="records",
        force_ascii=False,
        indent=4
    )

    result.to_csv(
        csv_path,
        index=False,
        encoding="utf-8-sig"
    )

    # ==========================================
    # ВЫВОД РЕЗУЛЬТАТОВ
    # ==========================================

    print("\n========== РЕЗУЛЬТАТ АНАЛИЗА ==========")

    if result.empty:
        print("Угроз по заданным правилам не обнаружено.")
    else:
        print(result.to_string(index=False))

        print(
            f"\nВсего обнаружено потенциальных угроз: {len(result)}"
        )

    print(f"\nJSON-отчёт сохранён: {json_path}")
    print(f"CSV-отчёт сохранён: {csv_path}")

    # График по количеству угроз по источникам
    if not result.empty:

        threat_counts = result["source"].value_counts()

        plt.figure(figsize=(9, 5))

        threat_counts.plot(
            kind="bar",
            title="Количество обнаруженных угроз по источникам"
        )

        plt.xlabel("Источник данных")
        plt.ylabel("Количество угроз")

        plt.xticks(rotation=0)
        plt.tight_layout()

        plt.savefig("main_report/threat_statistics.png", dpi=300)

        plt.close()

        print("График сохранён: threat_statistics.png")


    # ==========================================
    # ВЫВОД И ОТПРАВКА РЕЗУЛЬТАТОВ В TELEGRAM
    # ==========================================

    report_lines = []

    report_lines.append("🔐 РЕЗУЛЬТАТ АНАЛИЗА СИСТЕМЫ")
    report_lines.append("━━━━━━━━━━━━━━━━━━━━")

    if result.empty:

        report_lines.append("✅ Угроз не обнаружено.")

    else:

        report_lines.append(
            f"⚠️ Всего обнаружено угроз: {len(result)}"
        )

        report_lines.append("")

        # Каждая угроза отдельным блоком
        for index, row in result.iterrows():

            severity = str(row["severity"]).lower()

            if severity == "high":
                emoji = "🔴"
                severity_name = "HIGH"
            else:
                emoji = "🟠"
                severity_name = "MEDIUM"

            report_lines.append(
                f"{index + 1}. {emoji} {row['source'].upper()} — {severity_name}"
            )

            report_lines.append(
                f"   Индикатор: {row['indicator']}"
            )

            report_lines.append(
                f"   Описание: {row['details']}"
            )

            report_lines.append(
                f"   Оценка: {row['score']}"
            )

            report_lines.append("")

        # Статистика по источникам
        report_lines.append("━━━━━━━━━━━━━━━━━━━━")
        report_lines.append("📊 СТАТИСТИКА ПО ИСТОЧНИКАМ")

        source_counts = result["source"].value_counts()

        for source, count in source_counts.items():

            report_lines.append(
                f"• {source}: {count}"
            )

    report_text = "\n".join(report_lines)

    # ==========================================
    # ОТПРАВКА В TELEGRAM
    # ==========================================

    try:

        send_telegram_message(report_text)

        print("[INFO] Сообщение успешно отправлено в Telegram.")

    except Exception as error:

        print(f"[ERROR] Ошибка отправки в Telegram: {error}")


if __name__ == "__main__":
    main()
