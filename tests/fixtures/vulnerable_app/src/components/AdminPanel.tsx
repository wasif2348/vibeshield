import React from 'react'

export function AdminPanel() {
  const isAdmin = true
  const token = localStorage.getItem('auth_token')

  if (user.role === 'admin') {
    return <div>Admin Panel</div>
  }
  return null
}
