from django.urls import path
from . import views

urlpatterns = [
    path("", views.home, name="home"),
    path("verify/", views.verify, name="verify"),
    path("download/<str:filename>/", views.download, name="download"),
]
