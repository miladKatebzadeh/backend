from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('collector', '0001_telemetry')]
    operations = [
        migrations.CreateModel(name='SourceHeartbeat', fields=[
            ('source', models.CharField(max_length=32, primary_key=True, serialize=False)),
            ('last_success', models.DateTimeField()),
        ]),
        migrations.CreateModel(name='JenkinsCursor', fields=[
            ('job_name', models.CharField(max_length=255, primary_key=True, serialize=False)),
            ('last_completed', models.IntegerField()),
        ]),
    ]
