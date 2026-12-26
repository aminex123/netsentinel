import { useEffect, useRef, useState } from 'react'

export type StreamStatus = 'connecting' | 'connected' | 'disconnected'

export function useEventStream(onUpdate: () => void) {
  const [status, setStatus] = useState<StreamStatus>('connecting')
  const cbRef = useRef(onUpdate)
  cbRef.current = onUpdate

  useEffect(() => {
    let closed = false
    let retryMs = 1000
    let timer: number | undefined
    let es: EventSource | undefined

    const connect = () => {
      if (closed) return
      setStatus('connecting')
      es = new EventSource('/api/v1/stream')

      es.addEventListener('connected', () => {
        retryMs = 1000
        setStatus('connected')
      })

      es.addEventListener('event', () => {
        cbRef.current()
      })

      es.addEventListener('incident', () => {
        cbRef.current()
      })

      es.addEventListener('resync', () => {
        cbRef.current()
      })

      es.onerror = () => {
        setStatus('disconnected')
        es?.close()
        if (!closed) {
          timer = window.setTimeout(connect, retryMs)
          retryMs = Math.min(retryMs * 2, 15000)
        }
      }
    }

    connect()
    return () => {
      closed = true
      if (timer) window.clearTimeout(timer)
      es?.close()
    }
  }, [])

  return status
}
