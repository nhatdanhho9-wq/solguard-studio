use anchor_lang::prelude::*;
use std::io::Write;
use std::ops::DerefMut;
#[program]
pub mod close_with_defund {
    use super::*;
    pub fn close(ctx: Context<Close>) -> ProgramResult {
        let account = ctx.accounts.account.to_account_info();
        let dest_starting_lamports = ctx.accounts.destination.lamports();
        **ctx.accounts.destination.lamports.borrow_mut() = dest_starting_lamports.checked_add(account.lamports()).unwrap();
        **account.lamports.borrow_mut() = 0;
        let mut data = account.try_borrow_mut_data()?;
        for byte in data.deref_mut().iter_mut() { *byte = 0; }
        let dst: &mut [u8] = &mut data;
        let mut cursor = std::io::Cursor::new(dst);
        cursor.write_all(&anchor_lang::__private::CLOSED_ACCOUNT_DISCRIMINATOR).unwrap();
        Ok(())
    }
    pub fn force_defund(ctx: Context<ForceDefund>) -> ProgramResult {
        let account = &ctx.accounts.account;
        let data = account.try_borrow_data()?;
        assert!(data.len() > 8);
        let mut discriminator = [0u8; 8];
        discriminator.copy_from_slice(&data[0..8]);
        if discriminator != anchor_lang::__private::CLOSED_ACCOUNT_DISCRIMINATOR {
            return Err(ProgramError::InvalidAccountData);
        }
        let dest_starting_lamports = ctx.accounts.destination.lamports();
        **ctx.accounts.destination.lamports.borrow_mut() = dest_starting_lamports.checked_add(account.lamports()).unwrap();
        **account.lamports.borrow_mut() = 0;
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Close<'info> {
    account: Account<'info, Data>,
    /// CHECK: lamport recipient only
    destination: AccountInfo<'info>,
}
#[derive(Accounts)]
pub struct ForceDefund<'info> {
    /// CHECK: closed-account lamport sink, gated by discriminator
    account: AccountInfo<'info>,
    /// CHECK: lamport recipient only
    destination: AccountInfo<'info>,
}
#[account]
pub struct Data { data: u64 }
