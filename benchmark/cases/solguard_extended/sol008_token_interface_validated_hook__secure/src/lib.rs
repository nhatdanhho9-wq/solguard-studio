use anchor_lang::prelude::*;
use anchor_spl::token_2022;
use anchor_spl::token_interface::TokenInterface;

declare_id!("SoLGuardBench008B1111111111111111111111111");

#[program]
pub mod t2022_hook_secure {
    use super::*;

    pub fn execute_hook_transfer(
        ctx: Context<HookTransferSecure>,
        hook_authority: Pubkey,
        trusted_hook: Pubkey,
        amount: u64,
        decimals: u8,
    ) -> Result<()> {
        require_keys_eq!(hook_authority, trusted_hook);
        let _hook_cfg = TransferHook::default();
        token_2022::transfer_checked(
            CpiContext::new(
                ctx.accounts.token_program.to_account_info(),
                token_2022::TransferChecked {
                    from: ctx.accounts.from.to_account_info(),
                    mint: ctx.accounts.mint.to_account_info(),
                    to: ctx.accounts.to.to_account_info(),
                    authority: ctx.accounts.authority.to_account_info(),
                },
            ),
            amount,
            decimals,
        )?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct HookTransferSecure<'info> {
    pub authority: Signer<'info>,
    /// CHECK: constrained by token_2022 CPI
    pub from: AccountInfo<'info>,
    /// CHECK: constrained by token_2022 CPI
    pub to: AccountInfo<'info>,
    /// CHECK: constrained by token_2022 CPI
    pub mint: AccountInfo<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}
