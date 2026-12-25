'use strict';
const byId = id => document.getElementById(id);
let selected = null;
let selectedJob = null;
async function api(path, options = {}) {
  const response = await fetch(path, {...options, headers: {
    Authorization: 'Bearer ' + byId('token').value, ...(options.headers || {})
  }});
  const body = await response.json();
  if (!response.ok) throw new Error(JSON.stringify(body));
  return body;
}
async function refresh() {
  const data = await api('/v1/analyses');
  byId('jobs').replaceChildren();
  for (const job of data.items) {
    const row = document.createElement('li');
    const view = document.createElement('button');
    view.textContent = job.id + ' — ' + job.status;
    view.onclick = () => safe(async () => {
      selectedJob = job;
      byId('delete').disabled = false;
      selected = await api('/v1/analyses/' + job.id + '/results');
      byId('result').textContent = JSON.stringify(selected, null, 2);
      byId('download').disabled = false;
      byId('source').disabled = false;
    });
    row.append(view);
    if (['QUEUED', 'RUNNING'].includes(job.status)) {
      const cancel = document.createElement('button');
      cancel.textContent = 'Cancel';
      cancel.onclick = () => safe(async () => {
        await api('/v1/analyses/' + job.id + '/cancel', {method: 'POST'});
        await refresh();
      });
      row.append(cancel);
    }
    byId('jobs').append(row);
  }
}
async function safe(action) {
  try { await action(); byId('status').textContent = 'Updated'; }
  catch (error) { byId('status').textContent = error.message; }
}
byId('submit').onclick = () => safe(async () => {
  if (!byId('authorized').checked) throw new Error('Confirm authorization before uploading.');
  const ids = [];
  for (const file of byId('files').files) {
    const artifact = await api('/v1/artifacts', {method: 'POST', body: file,
      headers: {'Content-Type': 'application/octet-stream'}});
    ids.push(artifact.id);
  }
  for (let i = 0; i < ids.length; i += 50) {
    await api('/v1/batches', {method: 'POST', headers: {
      'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID()
    }, body: JSON.stringify({artifacts: ids.slice(i, i + 50)})});
  }
  await refresh();
});
byId('refresh').onclick = () => safe(refresh);
byId('download').onclick = () => {
  if (!selected) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(selected, null, 2)],
    {type: 'application/json'}));
  const link = document.createElement('a');
  link.href = url; link.download = 'yaradec-results.json'; link.click();
  URL.revokeObjectURL(url);
};

byId('source').onclick = () => safe(async () => {
  if (!selectedJob) return;
  const bundle = await api('/v1/analyses/' + selectedJob.id + '/source');
  const url = URL.createObjectURL(new Blob([JSON.stringify(bundle, null, 2)],
    {type: 'application/json'}));
  const link = document.createElement('a');
  link.href = url; link.download = 'yaradec-source-bundle.json'; link.click();
  URL.revokeObjectURL(url);
});
byId('delete').onclick = () => safe(async () => {
  if (!selectedJob) return;
  if (!confirm('Delete this artifact and its terminal analysis results? Active jobs must finish or be cancelled first.')) return;
  await api('/v1/artifacts/' + selectedJob.artifact_id, {method: 'DELETE'});
  selected = null; selectedJob = null;
  byId('result').textContent = 'Artifact and terminal results deleted.';
  for (const id of ['download', 'source', 'delete']) byId(id).disabled = true;
  await refresh();
});
