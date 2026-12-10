from django import forms

from apps.incidents.models import Incident
from apps.knowledge.models import KnowledgeCollection


class HandoffForm(forms.Form):
    take_ownership = forms.BooleanField(required=False, label='Take ownership')
    status = forms.ChoiceField(required=False, choices=[
        ('', 'Leave unchanged'),
        (Incident.Status.ACKNOWLEDGED, 'Acknowledged'),
        (Incident.Status.INVESTIGATING, 'Investigating'),
    ])
    note = forms.CharField(required=False, max_length=2000, widget=forms.Textarea(attrs={'rows': 4}))


class DocumentForm(forms.Form):
    collection = forms.ModelChoiceField(queryset=KnowledgeCollection.objects.none(), required=False,
        help_text='Leave empty to use the existing default collection.')
    title = forms.CharField(max_length=240, required=False)
    source = forms.CharField(max_length=240, required=False)
    content = forms.CharField(required=False, widget=forms.Textarea(attrs={'rows': 16}))
    file = forms.FileField(required=False, help_text='PDF, Markdown or plain text; max 25 MB.',
        widget=forms.ClearableFileInput(attrs={'accept': '.pdf,.md,.markdown,.txt'}))

    def __init__(self, *args, editing=False, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['collection'].queryset = KnowledgeCollection.objects.filter(archived_at__isnull=True).order_by('name')
        if editing:
            self.fields.pop('collection')
            self.fields.pop('file')
            self.fields['title'].required = True
            self.fields['content'].required = True

    def clean(self):
        data = super().clean()
        if not data.get('content') and not data.get('file'):
            raise forms.ValidationError('Enter text or upload a document.')
        if data.get('content') and data.get('file'):
            raise forms.ValidationError('Choose either text or a file, not both.')
        upload = data.get('file')
        if upload and not upload.name.lower().endswith(('.pdf', '.md', '.markdown', '.txt')):
            self.add_error('file', 'Use a PDF, Markdown or plain-text file.')
        return data


class CollectionForm(forms.ModelForm):
    class Meta:
        model = KnowledgeCollection
        fields = ('name', 'description')
        widgets = {'description': forms.Textarea(attrs={'rows': 4})}
