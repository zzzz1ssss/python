import os
import requests
import json
import hashlib
from dotenv import load_dotenv
load_dotenv()



api_key = os.getenv("API_KEY_VIRUSTOTAL")
if not api_key:
    raise RuntimeError("Не найден API_KEY_VIRUSTOTAL в файле .env")
else:
    print("Переменная найдена:", bool(api_key))

file_name = input("Введите имя файла для сканирования: ")
file_path = f"files_for_virustotal/{file_name}"


def upload_file_to_virustotal(file_path):
    url = "https://www.virustotal.com/api/v3/files"
    headers = {"x-apikey": api_key}

    with open(file_path, "rb") as file:
        files = {"file": (os.path.basename(file_path), file)}
        response = requests.post(url, headers=headers, files=files)

    return response


def get_file_hash(file_path):
    with open(file_path, "rb") as file:
        file_hash = hashlib.file_digest(file, "sha256").hexdigest()
    return file_hash


def get_file_report(file_hash):
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": api_key}
    response = requests.get(url, headers=headers)
    return response


action = input("1 — отправить файл, 2 — получить отчёт: ").strip()

if action == "1":
    response = upload_file_to_virustotal(file_path)
    response.raise_for_status()

    analysis_id = response.json()["data"]["id"]
    print("Файл отправлен. ID анализа:", analysis_id)

if action == "2":
    file_hash = get_file_hash(file_path)
    response = get_file_report(file_hash)

    if response.status_code == 404:
        print("Отчёт пока недоступен. Подождите")
    else:
        response.raise_for_status()
        report = response.json()["data"]["attributes"]
        print("sha-256:", file_hash)
        print(f"{'Результаты:':-^12}")
        print(json.dumps(report, indent=4, ensure_ascii=False))

        with open("files_for_virustotal/reports/report.json", "w", encoding="utf-8") as report_file:
            json.dump(report, report_file, indent=4, ensure_ascii=False)
            print("Отчёт сохранён в файле: files_for_virustotal/reports/report.json")

else:
    raise ValueError("Неверный выбор действия. Введите 1 или 2.")