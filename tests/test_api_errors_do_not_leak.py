"""JNET-3127: an API error response, and the event published for it, never carries the
exception's text unless the exception is one a service raises on purpose for the caller."""

from unittest.mock import MagicMock

import pytest
from aws_lambda_powertools.event_handler import APIGatewayRestResolver
from aws_lambda_powertools.event_handler.exceptions import NotFoundError
from sqlalchemy.exc import IntegrityError, OperationalError

from lambda_app_common.http import api_error_handler_for, inject_services
from lambda_app_common.http.middlewares import (
    CONFLICT_MESSAGE,
    missing_field_message,
    new_correlation_id,
)

from .helpers import body_of, lambda_context, proxy_event

SQL = "INSERT INTO invoices (organization, number) VALUES ('ACME', 'INV-SECRET-42')"
SECRET_PARAM = "INV-SECRET-42"


class Service:
    def __init__(self):
        self.event_bus = MagicMock()


def call(exc, context=None):
    service = Service()
    app = APIGatewayRestResolver()
    app.use(middlewares=[api_error_handler_for("things.api"), inject_services({"s": service})])

    @app.get("/boom")
    def boom():
        raise exc

    response = app.resolve(proxy_event(path="/boom"), context or lambda_context())
    return response, service.event_bus.publish.call_args.kwargs


def integrity_error():
    return IntegrityError(SQL, {"number": SECRET_PARAM}, Exception('duplicate key violates "uq_invoice_number"'))


def assert_published_without_text(published, error_type, raw_text):
    assert published["payload"]["error"] == error_type
    assert published["payload"]["correlation_id"] == "req-1"
    assert raw_text not in repr(published)


def test_an_integrity_error_is_a_409_with_a_fixed_message():
    response, published = call(integrity_error())

    assert response["statusCode"] == 409
    assert body_of(response)["message"] == CONFLICT_MESSAGE
    assert SECRET_PARAM not in response["body"] and "INSERT" not in response["body"]
    assert published["detail_type"] == "ConflictError"
    assert_published_without_text(published, "IntegrityError", SECRET_PARAM)


def test_any_other_database_error_is_a_generic_500_with_the_request_id():
    response, published = call(OperationalError(SQL, {"number": SECRET_PARAM}, Exception("connection refused")))

    assert response["statusCode"] == 500
    assert body_of(response)["message"] == "An unexpected error occurred. Reference: req-1"
    assert SECRET_PARAM not in response["body"]
    assert published["detail_type"] == "Error"
    assert_published_without_text(published, "OperationalError", SECRET_PARAM)


@pytest.mark.parametrize("exc", [
    TypeError("unsupported operand for 'Invoice' and 'secret_internal_name'"),
    AttributeError("'NoneType' object has no attribute 'secret_internal_name'"),
    RuntimeError("secret_internal_name blew up"),
])
def test_unexpected_errors_are_a_generic_500(exc):
    response, published = call(exc)

    assert response["statusCode"] == 500
    assert body_of(response)["message"] == "An unexpected error occurred. Reference: req-1"
    assert "secret_internal_name" not in response["body"]
    assert_published_without_text(published, type(exc).__name__, "secret_internal_name")


def test_a_value_error_keeps_its_message_for_the_portal_toast():
    response, published = call(ValueError("Invoice INV-1 is already exported"))

    assert response["statusCode"] == 400
    assert body_of(response)["message"] == "Invoice INV-1 is already exported"
    assert published["detail_type"] == "BadRequestError"
    assert_published_without_text(published, "ValueError", "already exported")


def test_a_missing_field_is_a_400_naming_only_the_field():
    response, published = call(KeyError("invoice_number"))

    assert response["statusCode"] == 400
    assert body_of(response)["message"] == "Missing or invalid field: invoice_number"
    assert published["detail_type"] == "BadRequestError"
    assert_published_without_text(published, "KeyError", "invoice_number")


@pytest.mark.parametrize("key", ["ACME secret value", 42, ("a", "b"), "x" * 80])
def test_a_key_that_is_not_a_field_name_is_never_echoed(key):
    assert missing_field_message(KeyError(key)) == "Missing or invalid field."
    assert missing_field_message(KeyError()) == "Missing or invalid field."


def test_a_deliberate_service_error_keeps_its_status_and_message():
    response, published = call(NotFoundError("Invoice not found"))

    assert response["statusCode"] == 404
    assert body_of(response)["message"] == "Invoice not found"
    assert published["detail_type"] == "NotFoundError"
    assert_published_without_text(published, "NotFoundError", "Invoice not found")


def test_the_correlation_id_falls_back_to_a_uuid_without_a_lambda_context():
    assert new_correlation_id(None)
    assert new_correlation_id(None) != new_correlation_id(None)
    assert new_correlation_id(lambda_context()) == "req-1"
