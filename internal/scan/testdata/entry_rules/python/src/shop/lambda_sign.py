import hashlib


def handler(event, context):
    # The SAM template names this function as the Lambda handler.
    return hashlib.sha3_384(event["body"].encode()).hexdigest()


def unlisted(body):
    # No template names it and no code calls it.
    return hashlib.shake_128(body.encode()).hexdigest(16)
