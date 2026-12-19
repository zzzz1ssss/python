
import os
import json
import requests
from datetime import datetime
from dotenv import load_dotenv
load_dotenv()

API_URL = "https://vulners.com/api/v3/search/lucene/"

api_key = os.getenv("API_KEY_VULNERS")
if not api_key:
    raise RuntimeError("Не найден API_KEY_VULNERS в файле .env")
else:
    print("Переменная найдена:", bool(api_key))


def search_vulnerabilities(software, version):
    """Поиск уязвимостей через API Vulners."""

    # Формируем поисковый запрос
    query = f'"{software}" AND "{version}"'

    headers = {
        "Content-Type": "application/json",
        "X-Api-Key": api_key
    }

    payload = {
        "query": query,
        "skip": 0,
        "size": 20,
        "fields": [
            "id",
            "title",
            "description",
            "published",
            "type",
            "cvelist"
        ]
    }

    try:
        print(f"\nПоиск уязвимостей: {software} {version}")

        response = requests.post(
            API_URL,
            headers=headers,
            json=payload,
            timeout=30
        )

        response.raise_for_status()
        result = response.json()

        if result.get("result") != "OK":
            print("Ошибка API:", result.get("data", {}))
            return

        data = result.get("data", {})
        vulnerabilities = data.get("search", [])

        print(f"\nНайдено записей: {len(vulnerabilities)}")

        # Сохранение результатов в JSON
        file_name = f"vulners_reports/vulners_results_{datetime.now().strftime('%d.%m.%Y_%H-%M-%S')}.json"
        with open(file_name, "w", encoding="utf-8") as file:
            json.dump(vulnerabilities, file, ensure_ascii=False, indent=4)

        print(f"\nРезультаты сохранены в {file_name}")

    except requests.exceptions.Timeout:
        print("Ошибка: превышено время ожидания ответа API.")

    except requests.exceptions.HTTPError as error:
        print("HTTP-ошибка:", error)
        print("Ответ сервера:", response.text[:1000])

    except requests.exceptions.RequestException as error:
        print("Ошибка соединения:", error)

    except ValueError:
        print("Ошибка: сервер вернул некорректный JSON.")


if __name__ == "__main__":
    print("=== Система поиска уязвимостей Vulners ===")

    software = input("Введите название ПО: ").strip()
    version = input("Введите версию ПО: ").strip()

    if software and version:
        search_vulnerabilities(software, version)
    else:
        print("Название ПО и версия обязательны!")
