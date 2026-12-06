import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import json

with open(file="botsv1.json", encoding = "utf-8") as f:
    data = json.load(f)

records = [item["result"] for item in data]
df = pd.DataFrame(records)

win_df = df[df['LogName'] == 'Security'].copy()
dns_df = df[df['LogName'] == 'DNS'].copy()

win_df['EventCode'] = pd.to_numeric(win_df['EventCode'], errors='coerce')
suspicious_ids = [
    4625,
    4672,
    4703,
    4697,
    4720,
    4728
]

# Ищем события из нашего списка
suspicious_win = win_df[
    win_df['EventCode'].isin(suspicious_ids)
].copy()

# Ищем создание процессов
process_events = win_df[win_df['EventCode'] == 4688].copy()

# Ключевые слова, которые будем искать
suspicious_words = [
    'powershell',
    'cmd.exe',
    'mimikatz',
    'psexec',
    'rundll32',
    'encodedcommand'
]

# Ищем подозрительные процессы
for word in suspicious_words:
    mask = process_events['Message'].str.contains(
        word,
        case=False,
        na=False
    )

    suspicious_win = pd.concat([
        suspicious_win,
        process_events[mask]
    ])

# Удаляем возможные дубликаты
suspicious_win = suspicious_win.drop_duplicates(subset=['EventCode', 'ComputerName', 'Message'])

# Проверяем, есть ли подозрительная метка в eventtype
dns_df['eventtype'] = dns_df['eventtype'].astype(str)

suspicious_dns = dns_df[
    dns_df['eventtype'].str.contains(
        'suspicious',
        case=False,
        na=False
    )
].copy()

print("Подозрительные DNS-запросы:")
print(suspicious_dns[['ComputerName', 'QueryName']])

# Функция для проверки домена
def check_domain(domain):

    # Если домен пустой
    if pd.isna(domain):
        return False

    # Разделяем домен на части
    parts = domain.split('.')

    # Проверяем длину частей
    for part in parts:
        if len(part) > 20:
            return True

    return False


# Применяем функцию
dns_df['long_domain'] = dns_df['QueryName'].apply(check_domain)

# Добавляем необычные домены
unusual_dns = dns_df[dns_df['long_domain'] == True]

print("Домены с длинными поддоменами:")
print(unusual_dns[['QueryName', 'ComputerName']])



# Считаем количество запросов к каждому домену
dns_counts = dns_df['QueryName'].value_counts()

print("Самые частые DNS-запросы:")
print(dns_counts.head(10))

# Получаем домены, к которым обращались больше 50 раз
frequent_domains = dns_counts[dns_counts > 50].index

frequent_dns = dns_df[
    dns_df['QueryName'].isin(frequent_domains)
].copy()

suspicious_dns = pd.concat([
    suspicious_dns,
    unusual_dns,
    frequent_dns
])

# Убираем повторения
suspicious_dns = suspicious_dns.drop_duplicates()

print("Всего подозрительных DNS-запросов:", len(suspicious_dns))

print(suspicious_dns[['QueryName', 'ComputerName']])


# Создаём таблицу с событиями Windows
win_result = pd.DataFrame()

win_result['Event'] = suspicious_win['EventCode'].astype(str)
win_result['Type'] = 'WinEventLog'

# Создаём таблицу с DNS
dns_result = pd.DataFrame()

dns_result['Event'] = suspicious_dns['QueryName']
dns_result['Type'] = 'DNS'

# Объединяем две таблицы
all_suspicious = pd.concat([
    win_result,
    dns_result
])

print(all_suspicious.head(10))


# Считаем количество событий
top_events = all_suspicious['Event'].value_counts().head(10)

print(top_events)

plt.figure(figsize=(12, 6))

sns.barplot(
    x=top_events.values,
    y=top_events.index,
    color='red'
)

plt.title('Топ-10 подозрительных событий')
plt.xlabel('Количество событий')
plt.ylabel('Тип события')

plt.tight_layout()

plt.show()


import matplotlib.pyplot as plt
import seaborn as sns

# Считаем количество каждого события
top_events = all_suspicious['Event'].value_counts().head(10)

# Создаём таблицу для графика
plot_data = top_events.reset_index()
plot_data.columns = ['Event', 'Count']

# Настраиваем внешний вид
sns.set_theme(style='whitegrid')

# Строим график
plt.figure(figsize=(12, 6))

sns.barplot(
    data=plot_data,
    x='Count',
    y='Event',
    color='red'
)

plt.title('Топ-10 подозрительных событий')
plt.xlabel('Количество событий')
plt.ylabel('Тип события')

plt.tight_layout()
plt.savefig('top10_suspicious_events.png', dpi=300)
plt.show()