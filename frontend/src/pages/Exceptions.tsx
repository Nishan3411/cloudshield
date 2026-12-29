import { useState, type FormEvent } from 'react'
import { api } from '../api'
import { refreshAll, shortDate, useApi } from '../lib'
import type { ExceptionRow, Me, PolicyResult } from '../types'
import { Empty, ErrorNote, Field, Load, PageHead, Panel, Status } from '../ui'

export function Exceptions({ me }: { me: Me }) {
  const rows = useApi<ExceptionRow[]>('/exceptions')
  const [adding, setAdding] = useState(false)
  const [error, setError] = useState<string>()
  const canEdit = me.role !== 'viewer'
  const revoke = async (id: number) => {
    setError(undefined)
    try { await api(`/exceptions/${id}`, { method: 'DELETE' }); refreshAll() } catch (e) { setError((e as Error).message) }
  }
  return (
    <>
      <PageHead title="Exceptions" lead="Risks somebody accepted, why, and until when. After the end date the finding counts again.">
        {canEdit && !adding && <button className="primary" onClick={() => setAdding(true)}>Add exception</button>}
      </PageHead>
      {error && <ErrorNote>{error}</ErrorNote>}
      {adding && <Add close={() => setAdding(false)} />}
      <Load from={rows}>{(all) => all.length === 0 ? <Empty title="Nothing has been accepted">Open a finding and choose "Accept this risk" to add one.</Empty> : (
        <div className="scroll"><table>
          <thead><tr><th>Check</th><th>Resource</th><th>Reason</th><th>Added by</th><th>Ends</th><th>State</th><th><span className="sr-only">Actions</span></th></tr></thead>
          <tbody>{all.map((r) => (
            <tr key={r.id}><td>{r.title}<br /><small>{r.policy}</small></td><td><code className="uid">{r.resource_pattern}</code></td><td>{r.reason}</td><td>{r.created_by}</td><td className="nowrap">{shortDate(r.expires_at)}</td>
              <td><Status status={r.status} /></td><td>{canEdit && r.status === 'active' && <button className="quiet" onClick={() => revoke(r.id)}>End now</button>}</td></tr>
          ))}</tbody>
        </table></div>
      )}</Load>
    </>
  )
}

function Add({ close }: { close: () => void }) {
  const policies = useApi<PolicyResult[]>('/policies')
  const [error, setError] = useState<string>()
  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const form = new FormData(e.currentTarget)
    try {
      await api('/exceptions', { body: { policy: form.get('policy'), resource_pattern: form.get('pattern'), reason: form.get('reason'), days: Number(form.get('days')) } })
      refreshAll()
      close()
    } catch (problem) { setError((problem as Error).message) }
  }
  return (
    <Panel title="New exception">
      <form className="inline-form" onSubmit={submit}>
        <Field label="Check">{(p) => <select {...p} name="policy" required>{policies.data?.map((x) => <option key={x.id} value={x.id}>{x.id}: {x.title}</option>)}</select>}</Field>
        <Field label="Resource ID" hint="An exact ID, or a pattern with * and ?">{(p) => <input {...p} name="pattern" required maxLength={500} spellCheck={false} />}</Field>
        <Field label="Reason" hint="At least 10 characters">{(p) => <textarea {...p} name="reason" required minLength={10} maxLength={500} rows={2} />}</Field>
        <Field label="Valid for (days)">{(p) => <input {...p} name="days" type="number" min={1} max={365} defaultValue={30} required />}</Field>
        {error && <ErrorNote>{error}</ErrorNote>}
        <div className="act"><button className="primary">Add exception</button><button type="button" onClick={close}>Cancel</button></div>
      </form>
    </Panel>
  )
}
