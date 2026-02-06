from django import forms

class UploadCSVForm(forms.Form):
    file = forms.FileField()
    email_col = forms.CharField(
        required=False,
        help_text="Optional: exact column name containing emails (e.g., Email, email_address)."
    )
