"""Manual live Loki probe; importing test discovery must not contact the lab."""
from daystrom.loki import LokiClient


def main():
    client = LokiClient()

    result = client.query_range(
        '{app=~"sable|vesper"}',
        limit=200,
    )


    for stream in result["data"]["result"]:
        labels = stream["stream"]

        for timestamp, message in stream["values"]:
            print(
                timestamp,
                labels.get("host"),
                labels.get("app"),
                labels.get("log_type"),
                message,
            )


if __name__ == '__main__':
    main()
