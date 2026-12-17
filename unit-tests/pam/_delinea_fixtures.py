"""Shared builders for the Delinea PAM import tests."""


def items(**values):
    """Secret Server ``items`` list. ``private_key`` becomes slug ``private-key``."""
    return [{'slug': key.replace('_', '-'), 'itemValue': value} for key, value in values.items()]


def secret(secret_id, name, template_id=None, **extra):
    row = {'id': secret_id, 'name': name, 'items': extra.pop('items', [])}
    if template_id is not None:
        row['secretTemplateId'] = template_id
    row.update(extra)
    return row


def resources(document):
    return document['pam_data']['resources']


def by_title(document, title):
    return next(resource for resource in resources(document) if resource['title'] == title)


def user_titles(resource):
    return [user['title'] for user in resource['users']]


def connection(resource):
    return resource['pam_settings']['connection']
