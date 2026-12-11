from django.urls import path
from . import views

urlpatterns = [
    path("invoices/<int:pk>/", views.invoice_detail),
    path("invoices/<int:pk>/delete/", views.invoice_delete),
    path("mine/<int:pk>/", views.my_invoice),
]
