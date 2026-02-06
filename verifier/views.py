from django.http import Http404, FileResponse
from django.shortcuts import render, redirect
from django.conf import settings

from .forms import UploadCSVForm
from .services import save_uploaded_file, verify_csv

def home(request):
    form = UploadCSVForm()
    return render(request, "index.html", {"form": form})

def verify(request):
    if request.method != "POST":
        return redirect("home")

    form = UploadCSVForm(request.POST, request.FILES)
    if not form.is_valid():
        return render(request, "index.html", {"form": form})

    uploaded_file = form.cleaned_data["file"]
    email_col = form.cleaned_data.get("email_col") or None

    try:
        uploaded_path = save_uploaded_file(uploaded_file)
        result = verify_csv(uploaded_path, email_col=email_col)
        return render(request, "result.html", result)
    except Exception as e:
        # show error on page
        return render(request, "index.html", {"form": form, "error": str(e)})

def download(request, filename: str):
    path = settings.OUTPUT_DIR / filename
    if not path.exists():
        raise Http404("File not found")

    return FileResponse(open(path, "rb"), as_attachment=True, filename=filename)
