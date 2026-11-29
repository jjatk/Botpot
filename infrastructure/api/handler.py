import json
import os
import boto3

dynamodb = boto3.resource("dynamodb")
table = dynamodb.Table(os.environ["TABLE_NAME"])


def response(status_code, data):
    return {
        "statusCode": status_code,
        "headers": {
            "Content-Type": "application/json"
        },
        "body": json.dumps(data, default=str)
    }


def lambda_handler(event, context):
    route = event.get("routeKey")

    # Check if the API is running
    if route == "GET /v1/health":
        return response(200, {
            "status": "healthy"
        })

    if route == "GET /v1/sessions/{id}":
        session_id = event["pathParameters"]["id"]

        result = table.get_item(
            Key={
                "pk": f"SESSION#{session_id}",
                "sk": "METADATA"
            }
        )

        item = result.get("Item")

        if not item:
            return response(404, {
                "error": "Session not found"
            })

        return response(200, item)

    return response(404, {
        "error": "Route not found"
    })