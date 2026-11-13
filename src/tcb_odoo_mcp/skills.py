"""Built-in query recipes for common Odoo questions.

Each skill tells which model, domain, fields and grouping answer a common business
question, so an assistant can pick the right call quickly. These are our own recipes.
"""

SKILLS = {
    "confirmed_sales_total": {
        "name": "confirmed_sales_total",
        "summary": "Total value and count of confirmed sales orders",
        "model": "sale.order",
        "domain": [["state", "=", "sale"]],
        "aggregate": {"fields": ["amount_total:sum"], "group_by": []},
    },
    "top_sales_orders": {
        "name": "top_sales_orders",
        "summary": "Highest value sale orders",
        "model": "sale.order",
        "fields": ["name", "partner_id", "amount_total", "state", "date_order"],
        "order": "amount_total desc",
    },
    "unpaid_invoices": {
        "name": "unpaid_invoices",
        "summary": "Posted customer invoices that are not fully paid",
        "model": "account.move",
        "domain": [["move_type", "=", "out_invoice"], ["state", "=", "posted"],
                   ["payment_state", "in", ["not_paid", "partial"]]],
        "fields": ["name", "partner_id", "amount_total", "amount_residual", "payment_state"],
        "order": "amount_residual desc",
    },
    "receivables_payables": {
        "name": "receivables_payables",
        "summary": "Customer receivable and vendor payable balances",
        "model": "account.move.line",
        "domain": [["parent_state", "=", "posted"],
                   ["account_id.account_type", "in", ["asset_receivable", "liability_payable"]]],
        "aggregate": {"fields": ["balance:sum"], "group_by": ["account_id"]},
    },
    "leads_by_stage": {
        "name": "leads_by_stage",
        "summary": "CRM leads grouped by stage",
        "model": "crm.lead",
        "aggregate": {"fields": ["__count"], "group_by": ["stage_id"]},
    },
}


def find(query=""):
    q = (query or "").strip().lower()
    out = []
    for s in SKILLS.values():
        if not q or q in s["name"].lower() or q in s["summary"].lower():
            out.append({"name": s["name"], "summary": s["summary"]})
    return out


def get(name):
    return SKILLS.get(name, {})
