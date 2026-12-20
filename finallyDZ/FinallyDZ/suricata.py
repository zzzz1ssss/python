import json
import pandas as pd

# Загружаем логи Suricata
events = []

with open("suricata_logs/suricata_eve_sample.json", "r", encoding="utf-8") as file:
    for line in file:
        events.append(json.loads(line))

# Преобразуем в DataFrame
df = pd.DataFrame(events)

# Выводим события
print(df)

# Находим подозрительные события
alerts = df[df["event_type"] == "alert"]

print("\nОбнаруженные угрозы:")
print(alerts[["src_ip", "dest_ip", "alert"]])