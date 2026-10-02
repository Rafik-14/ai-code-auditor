"""Planted duplicate code: an exact copy and a renamed copy."""


def summarise_orders(orders):
    total = 0
    count = 0
    for order in orders:
        if order["status"] == "paid":
            total += order["amount"]
            count += 1
    average = total / count if count else 0
    return {"total": total, "count": count, "average": average}


def summarise_paid_orders(orders):
    total = 0
    count = 0
    for order in orders:
        if order["status"] == "paid":
            total += order["amount"]
            count += 1
    average = total / count if count else 0
    return {"total": total, "count": count, "average": average}


def summarise_invoices(invoices):
    paid_sum = 0
    paid_count = 0
    for invoice in invoices:
        if invoice["status"] == "paid":
            paid_sum += invoice["amount"]
            paid_count += 1
    mean = paid_sum / paid_count if paid_count else 0
    return {"total": paid_sum, "count": paid_count, "average": mean}
