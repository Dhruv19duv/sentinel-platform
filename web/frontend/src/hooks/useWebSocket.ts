/**
 * SENTINEL Dashboard — WebSocket Hook
 * Real-time event streaming from the backend.
 * Subscribes to alerts, network flows, and system events.
 */

import { useEffect, useRef, useState, useCallback } from 'react'

type WSEventType =
  | 'alert.new'
  | 'new_alert'
  | 'threat.update'
  | 'network.flow'
  | 'siem.event'
  | 'scan.progress'
  | 'incident.update'
  | 'compliance.change'

interface WSEvent {
  event: WSEventType
  data: any
}

type EventHandler = (data: any) => void

interface UseWebSocketOptions {
  url?: string
  reconnectInterval?: number
  maxReconnectAttempts?: number
}

export function useWebSocket(options: UseWebSocketOptions = {}) {
  const {
    url = `ws://${window.location.hostname}:8000/ws?client_id=dashboard`,
    reconnectInterval = 5000,
    maxReconnectAttempts = 10,
  } = options

  const [connected, setConnected] = useState(false)
  const [lastEvent, setLastEvent] = useState<WSEvent | null>(null)
  const wsRef = useRef<WebSocket | null>(null)
  const handlersRef = useRef<Map<WSEventType, Set<EventHandler>>>(new Map())
  const reconnectCountRef = useRef(0)
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  const connect = useCallback(() => {
    if (wsRef.current?.readyState === WebSocket.OPEN) return

    try {
      const ws = new WebSocket(url)
      wsRef.current = ws

      ws.onopen = () => {
        console.log('[WS] Connected to SENTINEL API')
        setConnected(true)
        reconnectCountRef.current = 0
      }

      ws.onmessage = (event) => {
        try {
          const parsed: WSEvent = JSON.parse(event.data)
          setLastEvent(parsed)

          // Dispatch to registered handlers
          const handlers = handlersRef.current.get(parsed.event)
          if (handlers) {
            handlers.forEach((handler) => handler(parsed.data))
          }
        } catch (err) {
          console.warn('[WS] Failed to parse message:', err)
        }
      }

      ws.onclose = () => {
        console.log('[WS] Disconnected')
        setConnected(false)
        wsRef.current = null

        // Auto-reconnect
        if (reconnectCountRef.current < maxReconnectAttempts) {
          reconnectCountRef.current++
          console.log(`[WS] Reconnecting (${reconnectCountRef.current}/${maxReconnectAttempts})...`)
          reconnectTimerRef.current = setTimeout(connect, reconnectInterval)
        }
      }

      ws.onerror = (err) => {
        console.error('[WS] Error:', err)
        ws.close()
      }
    } catch (err) {
      console.error('[WS] Connection failed:', err)
    }
  }, [url, reconnectInterval, maxReconnectAttempts])

  useEffect(() => {
    connect()
    return () => {
      if (reconnectTimerRef.current) {
        clearTimeout(reconnectTimerRef.current)
      }
      wsRef.current?.close()
    }
  }, [connect])

  const subscribe = useCallback((eventType: WSEventType, handler: EventHandler) => {
    if (!handlersRef.current.has(eventType)) {
      handlersRef.current.set(eventType, new Set())
    }
    handlersRef.current.get(eventType)!.add(handler)

    return () => {
      handlersRef.current.get(eventType)?.delete(handler)
    }
  }, [])

  const send = useCallback((data: any) => {
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify(data))
    }
  }, [])

  return {
    connected,
    lastEvent,
    subscribe,
    send,
    reconnect: connect,
  }
}
