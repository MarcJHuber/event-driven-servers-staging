# PasswordExpr
set all_graphs {
  tac_plus-ng/PasswordExpr
  {line
    {or
      {line
        'clear cleartextPassword
      }
      {line
        '6 ciscoIOSType6Password
      }
      {line
        '7 ciscoIOSType7Password
      }
      {line
        'tacng tacngCryptPassword
      }
      {line
        'login
      }
      {line
        'permit
      }
      {line
        'deny
      }
      {line
        'error
      }
    }
  }
}
