# Импорт на необходимите библиотеки
import pyshark  # библиотека за прихващане и анализ на мрежови пакети
import time  # модул за работа с време (таймери, закъснения и др.)
from collections import defaultdict  # структура от данни за създаване на речници с автоматична стойност по подразбиране
from influxdb_client import InfluxDBClient, Point, WriteOptions  # клиент за връзка с InfluxDB база

# Конфигурационни параметри за InfluxDB
INFLUX_URL = "http://localhost:8086"  # адрес на InfluxDB сървъра (локално на Raspberry Pi)
INFLUX_TOKEN = "YOUR_TOKEN"  # API токен за достъп
INFLUX_ORG = "tu-sofia"  # организация в InfluxDB
INFLUX_BUCKET = "network"  # bucket (логически контейнер за данни)
INTERFACE = "wlan0"  # мрежов интерфейс, от който ще се прихващат пакети

# Създаване на клиент за връзка с InfluxDB
client = InfluxDBClient(url=INFLUX_URL, token=INFLUX_TOKEN, org=INFLUX_ORG)

# Инициализация на API за запис с определени настройки (batch_size, flush_interval)
write_api = client.write_api(write_options=WriteOptions(batch_size=100, flush_interval=1000))

# Стартиране на прихващането на пакети от избрания мрежов интерфейс
capture = pyshark.LiveCapture(interface=INTERFACE)

# Речник за броене на пакети по протокол (напр. TCP, UDP, ICMP и др.)
packet_counts = defaultdict(int)

# Времеви маркер за последния запис в базата
last_flush = time.time()

# Основен цикъл за непрекъснато прихващане и обработка на пакети
for pkt in capture.sniff_continuously():
    try:
        # Определяне на най-високия протоколен слой за даден пакет
        proto = pkt.highest_layer if hasattr(pkt, "highest_layer") else "unknown"
        # Увеличаване на брояча за съответния протокол
        packet_counts[proto] += 1
    except Exception:
        # Игнориране на грешки при обработка на пакета
        continue

    # Проверка дали е изминала 1 секунда от последното записване
    if time.time() - last_flush >= 1:
        for proto, count in packet_counts.items():
            # Създаване на запис (Point) за InfluxDB
            p = (
                Point("packets")  # измерване с име "packets"
                .tag("protocol", proto)  # етикет: протоколът (TCP, UDP, ICMP...)
                .field("count", count)  # поле: брой пакети за този протокол
            )
            # Запис в базата
            write_api.write(bucket=INFLUX_BUCKET, org=INFLUX_ORG, record=p)
            # Отпечатване на информация в терминала за текущото състояние
            print(f"[{proto}] {count} packets")

        # Нулиране на брояча след запис
        packet_counts.clear()
        # Обновяване на времевия маркер
        last_flush = time.time()
