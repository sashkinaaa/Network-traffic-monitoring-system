import pyshark  # Импортира библиотеката PyShark за прихващане на мрежов трафик (Wireshark чрез Python)
from influxdb_client import InfluxDBClient, Point, WriteOptions  # Импортира клиент за InfluxDB, точки за писане и опции за писане

# Настройки за InfluxDB
INFLUX_URL = "http://localhost:8086"  # URL на InfluxDB сървъра
INFLUX_TOKEN = "YOUR_TOKEN"  # Токен за достъп
INFLUX_ORG = "tu-sofia"  # Организация в InfluxDB
INFLUX_BUCKET = "network"  # Bucket (съхранение на данни) в InfluxDB
INTERFACE = "wlan0"  # Мрежов интерфейс, който ще се следи (безжична карта)

# Създава клиент за InfluxDB и API за запис
client = InfluxDBClient(url=INFLUX_URL, token=INFLUX_TOKEN, org=INFLUX_ORG)
write_api = client.write_api(write_options=WriteOptions(batch_size=100, flush_interval=1000))
# batch_size = колко точки се пишат наведнъж
# flush_interval = интервал на запис в милисекунди

# Настройка на прихващане на трафик на интерфейса, филтриране само на DNS заявки
capture = pyshark.LiveCapture(interface=INTERFACE, bpf_filter="udp port 53")

print(f"Засичане на DNS заявки на {INTERFACE}...")  # Извежда съобщение в конзолата

# Основен цикъл за прихващане на пакети
for pkt in capture.sniff_continuously():  # sniff_continuously() – безкрайно следене на трафика
    try:
        # Проверява дали пакетът съдържа DNS слой и дали има име на заявка (qry_name)
        if hasattr(pkt, "dns") and hasattr(pkt.dns, "qry_name"):
            # Проверява дали пакетът е DNS заявка, а не отговор
            if int(pkt.dns.flags_response) == 0:
                domain = pkt.dns.qry_name  # Взима домейн името от заявката
                src = pkt.ip.src if hasattr(pkt, "ip") else "unknown"  # IP адрес на източника
                dst = pkt.ip.dst if hasattr(pkt, "ip") else "unknown"  # IP адрес на дестинацията

                # Създава точка за InfluxDB с тагове и поле
                point = Point("dns_queries") \
                    .tag("src", src) \
                    .tag("dst", dst) \
                    .field("domain", domain)
                
                # Записва точката в InfluxDB
                write_api.write(bucket=INFLUX_BUCKET, org=INFLUX_ORG, record=point)

                # Показва информация за пакета в конзолата
                print(f"{src} -> {dst} : {domain}")
    except Exception:
        continue  # Пропуска пакети, които предизвикват грешка
