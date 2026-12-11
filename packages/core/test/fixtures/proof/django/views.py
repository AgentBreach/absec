from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect
from django.views.decorators.http import require_POST
from django.http import JsonResponse


def invoice_detail(request, pk):
    invoice = get_object_or_404(Invoice, pk=pk)
    return JsonResponse({"total": invoice.total})


@require_POST
def invoice_delete(request, pk):
    Invoice.objects.filter(pk=pk).delete()
    return redirect(request.GET.get("next"))


@login_required
def my_invoice(request, pk):
    invoice = get_object_or_404(Invoice, pk=pk, owner=request.user)
    return JsonResponse({"total": invoice.total})
